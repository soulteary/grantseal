# grantseal — 离线软件授权系统（简体中文）

[English](../enUS/README.md) | [中文文档](./README.md) —— 返回[项目 README](../../README.md)

相关文档：[架构](./architecture.md) · [质量与覆盖率](./quality.md) · [性能](./performance.md) · [安全](../../SECURITY.md) · [离线交付](./delivery.md)

grantseal 是使用 Go 1.27.5 **纯标准库**实现的离线软件授权库与 CLI。它负责签发、
验证与管理签名授权文件，支持设备绑定、功能/额度门禁、带宽限期
的到期策略、时钟回拨检测以及签名撤销列表。它的目标是提高伪造与离线篡改的成本——
而非让软件不可破解；诚实的边界见 [`../../SECURITY.md`](../../SECURITY.md)。

**Grantseal v2.0.0 候选版本**默认使用 ML-DSA-65 签发协议 v3 文件，验证时要求 ML-DSA
或完整的混合签名。接受 Ed25519 v2 需显式启用兼容策略。详见[发布准备情况](v2-readiness.md)。
新部署见[后量子签名实操](post-quantum.md)，存量部署见[兼容矩阵](compatibility.md)、
[密钥管理](key-management.md)和[迁移指南](migration.md)。请先更新客户端，再下发 v3 文件。
可信策略文件、强制撤销列表及设备验收见[离线部署指南](offline-policy.md)。

## 架构

```
pkg/license/       客户端验证（仅公钥，fail-closed）
pkg/fingerprint/   跨平台设备指纹
internal/suite/    签名算法与复合签名编码
internal/issuer/   在签发端执行私钥操作
cmd/license-tool/  签发、验证和诊断
cmd/grantseal-bench/  使用公开样本进行本地基准测试
examples/          客户端集成 + 批量签发配置
```

Go 限制 Grantseal 目录树之外的代码直接导入这些内部包。SDK 通过 `internal/suite` 验签。
客户端只需部署可信验证公钥和策略，生产签名私钥保留在签发端。

可运行示例与多场景签发/验证配置见
[`../../examples/README.md`](../../examples/README.md)。

## 数据模型（`pkg/license.Payload`）

- `schema_version`：仅接受 `2`，未知版本直接拒绝。
- `license_id` / `serial_number`：签发时用 `crypto/rand` 生成。
- `product_id`：必填，默认必须与调用方提供的产品标识匹配。
- `edition`：`trial`/`basic`/`professional`/`enterprise`（白名单）。
- `license_type`：`trial`/`subscription`/`lifetime`（白名单）。`trial` 与 `subscription` **必须**带 `expires_at`；`lifetime` **不得**带 `expires_at` 且永不过期。
- `issued_at` / `not_before` / `expires_at`：RFC3339 UTC。`issued_at` 不得晚于 `expires_at`，`not_before` 不得早于 `issued_at`；`lifetime` 无 `expires_at` 即永久。
- `grace_period_days`：0–3650，到期后的宽限期。
- `features`：与 edition 默认功能取并集。
- `limits`：非负、带范围校验的整型。
- `device_binding`：`none`/`single`/`multi` + 设备指纹列表。
- `version_constraint`：`min/max_version` + `maintenance_until` + `covered_max_version`。`maintenance_until` 未过期时，范围内所有版本均被覆盖；过期后，仅 `<= covered_max_version` 的版本仍被覆盖，更高版本判为 `LICENSE_VERSION_UNSUPPORTED`。未携带 `covered_max_version` 的旧许可回退到旧行为（严格高于 `min_version`（维护基线）的版本不被覆盖；若 `min_version` 也为空则跳过该门）。**fail-closed：** 若许可声明了任意版本约束，但调用方未传入运行版本（或传入无法解析的版本），验证直接拒绝并返回 `LICENSE_VERSION_UNSUPPORTED`。因此只要许可可能携带版本约束，调用方就必须传入 `ProductVersion`。
- `metadata`：自由字符串映射。
- `key_id`：必须与签名密钥、信封一致。

[v2 信封](protocol-v2.md) 使用单个 `signature` 字段和未加标签的 Ed25519 密钥。
[v3 信封](protocol-v3.md) 使用含一个完整签名的 `signatures` 数组，认证协议、用途、算法、
密钥标识与规范化载荷。v3 公钥带算法标签。两种格式的数据字段都使用带填充的 Base64URL。

## 验证流程

1. 读取不超过 64 KiB 的授权文件，获取时间，默认检查调用方是否提供产品标识。
2. 依据受信策略与公钥验证信封签名，核对载荷内的密钥标识、密钥在签发时的有效性及规范化编码。
3. 如已提供签名撤销列表，检查其签名套件。配置强制撤销时，还要检查列表标识、最低序号和有效期。随后检查授权字段、撤销状态、产品、生效时间、版本、设备绑定、到期时间和宽限期。
4. 若启用了防回拨存储，仅对有效或处于宽限期的试用和订阅许可检查并保存状态。状态文件损坏时返回
   `LICENSE_STATE_INTEGRITY_FAILURE`。永久许可不会读写或重置该文件。
5. 仅在校验成功后使用只读的 `ValidationResult`。所有错误都必须处理，包括无法识别的错误。

## 签发配置

`issue` 命令读取 JSON 配置并签名生成许可。完整示例见
[`../../examples/issue-config.json`](../../examples/issue-config.json)，各场景变体见
[`../../examples/scenarios/`](../../examples/scenarios/)。字段说明：

- **`key_id`** *(必填)* —— 载荷和信封中记录的签名密钥标识，例如 `"k1"`。客户端应在该标识下登记对应的公钥。
- **`product_id`** *(必填)* —— 该许可对应的产品；客户端不匹配时返回
  `LICENSE_PRODUCT_MISMATCH`。示例：`"acme-app"`。
- **`customer_id`** —— 稳定的客户标识。示例：`"cust_00042"`。
- **`customer_name`** —— 可读的客户名称。示例：`"ACME Corporation"`。
- **`edition`** *(必填)* —— `trial`/`basic`/`professional`/`enterprise` 之一
  （白名单），决定默认功能集。
- **`license_type`** *(必填)* —— `trial`/`subscription`/`lifetime` 之一（白名单）。
  **时间约束：** `trial` 与 `subscription` **必须**带 `expires_at`；`lifetime`
  **不得**带 `expires_at` 且永不过期。
- **`not_before`** *(可选)* —— RFC3339 UTC 激活时间，不得早于 `issued_at`。普通验证允许一定的时钟偏移。
- **`expires_at`** —— RFC3339 UTC 到期时间。`trial` 和 `subscription` 必填，`lifetime` 须省略。不得早于 `issued_at`。普通验证会考虑时钟偏移和已配置的宽限期。
- **`grace_period_days`** —— 整数 `0`–`3650`，在 `expires_at` 之后延长可用期
  （状态 `grace`），超出后才判 `LICENSE_EXPIRED`。
- **`features`** —— 授予的功能标志字符串数组，与 edition 默认功能取并集。示例：
  `["export_pdf", "webhooks"]`。
- **`limits`** —— 非负整型额度映射，带范围校验。示例：
  `{"max_seats": 50, "max_projects": 200}`。未声明的 key 被 `CheckLimit` 视为
  **无限制**。
- **`device_binding`** —— `{"mode": "none"|"single"|"multi", "device_ids": [...]}`。
  `single`/`multi` 绑定到列出的指纹；设备不匹配返回 `LICENSE_DEVICE_MISMATCH`。
- **`version_constraint`** —— `{"min_version", "max_version", "maintenance_until",
  "covered_max_version"}`。`maintenance_until` 未过期时范围内所有版本均被覆盖；
  过期后仅 `<= covered_max_version` 仍被覆盖（否则 `LICENSE_VERSION_UNSUPPORTED`）。
- **`metadata`** —— 自由的 `string → string` 映射，供签发方记账（如 `order_id`、
  `region`），验证器不做解释。

> `license_id` 与 `serial_number` 通常在签发时用 `crypto/rand` 生成；场景固定数据
> 显式写死 `license_id` 只是为了让撤销断言可复现。

## CLI 用法

在本分支的干净工作区根目录执行。示例订阅在签发时生效，2099 年到期。
`-version` 指被授权的产品版本。正式签发前，请按合同设置到期日和维护截止日。

```bash
# 在本地生成私钥（Unix 权限为 0600），请勿提交私钥。
go run ./cmd/license-tool keygen -key-id k1 -out-dir ./_keys

# 从私钥打印公钥
go run ./cmd/license-tool public-key -key ./_keys/k1-private.key

# 从 JSON 配置签发授权
go run ./cmd/license-tool issue -config examples/issue-config.json \
  -key ./_keys/k1-private.key -out customer.lic

# 验证 + 策略校验(客户端)
go run ./cmd/license-tool verify -license customer.lic -pubkey ./_keys/k1-public.key \
  -product acme-app -version 1.4.0

# 校验签名和算法策略并显示载荷，仅用于诊断
go run ./cmd/license-tool inspect -license customer.lic -pubkey ./_keys/k1-public.key

# 设备指纹 / 申请码
go run ./cmd/license-tool fingerprint -namespace acme-app -json
go run ./cmd/license-tool fingerprint -namespace acme-app -request-code

# 同一份撤销列表沿用 -list-id，每次发布递增 -sequence。
# schema 2 列表必须指定 -ttl 或 -expires-at，二选一。
go run ./cmd/license-tool revoke-list -key ./_keys/k1-private.key -key-id k1 \
  -ids lic_abc,lic_def -list-id acme-revocation -sequence 1 -ttl 8760h -out revoked.json

# 打印 license-tool 版本
go run ./cmd/license-tool version
```

## 安装与 Docker

CLI 仅凭公钥即可验证许可。涉及签名的操作应限于可信签发环境。
在本分支执行 `go build -o ./license-tool ./cmd/license-tool` 构建候选版本。
以下渠道提供已发布版本。Docker 示例显式指定算法和策略，兼容 v1.5.0 与候选版本。
实际部署时应固定已验证的镜像摘要。

- **发布二进制**：从[发布页](https://github.com/soulteary/grantseal/releases)下载。
- **Homebrew（macOS / Linux）：**

```bash
brew tap soulteary/tap
brew install soulteary/tap/grantseal
```

- **Docker：**`docker pull soulteary/grantseal:latest`

> **私钥安全** — 私钥只保存在可信签发端。生成密钥时挂载可写目录，签发时只读挂载私钥，验证时只需挂载公钥和许可。请在空目录中生成示例密钥。

```bash
# 在宿主机上分别存放密钥和签发的许可文件。
mkdir -p examples/out/docker/keys examples/out/docker/licenses
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/examples/out/docker/keys:/work/keys" \
  soulteary/grantseal:latest \
  keygen -algorithm ml-dsa-65 -key-id k1 -out-dir /work/keys

# 签发时只读挂载私钥和配置文件。
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/examples/out/docker/keys/k1-private.key:/work/keys/k1-private.key:ro" \
  -v "$PWD/examples/issue-config.json:/work/examples/issue-config.json:ro" \
  -v "$PWD/examples/out/docker/licenses:/work/licenses" \
  soulteary/grantseal:latest \
  issue -algorithm ml-dsa-65 -config /work/examples/issue-config.json \
  -key /work/keys/k1-private.key -out /work/licenses/customer.lic

# 验证时只需挂载公钥和许可文件。示例许可包含版本约束，请传入产品版本。
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/examples/out/docker/licenses/customer.lic:/work/licenses/customer.lic:ro" \
  -v "$PWD/examples/out/docker/keys/k1-public.key:/work/keys/k1-public.key:ro" \
  soulteary/grantseal:latest \
  verify -policy require-post-quantum -license /work/licenses/customer.lic -pubkey /work/keys/k1-public.key \
  -product acme-app -version 1.4.0
```

## 校验发布产物

从 GitHub 网页创建的版本可能在验证完成前就已可见，请等待 [Release 工作流](https://github.com/soulteary/grantseal/actions/workflows/release.yml)成功。
事先选定可信标签。以下两个示例使用已发布的 v1.5.0，需要 Bash、已登录且支持构建证明校验的 GitHub CLI 和 Cosign。

第一个示例将 Linux AMD64 归档及相关文件下载到新目录，核对签名工作流和标签，要求校验清单恰好有一条记录匹配该归档，校验通过后输出文件路径。其他平台请调整 `archive`。发布页还提供独立的 CycloneDX 软件物料清单文件，后缀为 `.sbom.cdx.json`。

```bash
(
  set -eu
  repo=soulteary/grantseal
  tag=v1.5.0
  version=${tag#v}
  archive="grantseal_${version}_linux_amd64.tar.gz"
  dir=$(mktemp -d)
  cd "$dir"
  gh release download "$tag" --repo "$repo" --pattern 'checksums.txt*' --pattern "$archive*"
  identity="https://github.com/$repo/.github/workflows/release.yml@refs/tags/$tag"
  issuer=https://token.actions.githubusercontent.com
  cosign verify-blob --certificate checksums.txt.pem --signature checksums.txt.sig \
    --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" checksums.txt
  awk -v file="$archive" '$2 == file { print; n++ } END { exit n != 1 }' checksums.txt > selected.sha256
  if command -v sha256sum >/dev/null; then
    sha256sum -c selected.sha256
  else
    shasum -a 256 -c selected.sha256
  fi
  gh attestation verify "$archive" --repo "$repo"
  printf "%s/%s\n" "$dir" "$archive"
)
```

容器示例使用 Docker Buildx 解析一次版本标签，两个校验都通过后再部署输出的镜像摘要。若发布流程未能解析摘要，可能跳过镜像构建证明。缺少证明时应视为验证未完成。

```bash
(
  set -eu
  repo=soulteary/grantseal
  tag=v1.5.0
  image="docker.io/$repo:${tag#v}"
  digest=$(docker buildx imagetools inspect "$image" --format '{{.Manifest.Digest}}')
  test -n "$digest"
  pinned="docker.io/$repo@$digest"
  cosign verify --certificate-identity "https://github.com/$repo/.github/workflows/release.yml@refs/tags/$tag" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$pinned"
  gh attestation verify "oci://$pinned" --repo "$repo"
  printf "%s\n" "$pinned"
)
```

## 客户端集成（库）

导入 `github.com/soulteary/grantseal/v2/pkg/license`，传入含 `grantseal-public-v3:` 前缀的完整公钥文本。
如需校验旧的 Ed25519 文件，请显式配置[兼容策略](compatibility.md)。下例未强制要求撤销列表，也不跨重启保存时钟状态。需要时请配置
[`WithRequiredRevocation`](offline-policy.md) 和 [`WithRollbackStore`](../../SECURITY.md#clock--rollback-limits)。

```go
func authorize(trustedPublicKey string, seatsInUse int64) error {
    ring := license.NewKeyRing()
    if err := ring.AddEncodedKey(license.KeyEntry{KeyID: "k1", Enabled: true}, trustedPublicKey); err != nil {
        return err
    }

    mgr := license.NewManager(ring)
    res, err := mgr.LoadAndValidate("customer.lic", license.ValidationContext{
        ProductID:      "acme-app",
        ProductVersion: "1.4.0",
    })
    if err != nil {
        // 通过 license.CodeOf(err) 判断已知 SDK 错误，未知错误同样拒绝放行。
        return err
    }

    // 只读结果门面，用于功能/额度门禁：
    if err := res.RequireFeature("api"); err != nil {
        // license.CodeOf(err) == license.CodeFeatureUnavailable（"LICENSE_FEATURE_UNAVAILABLE"）
        // （CodeFeatureDenied 是指向同一 wire code 的 Go 别名）
        return err
    }
    // 强制要求声明额度。只有在业务允许缺省额度表示无限制时才用 CheckLimit。
    if err := res.RequireLimit("max_seats", seatsInUse); err != nil {
        // license.CodeOf(err) == CodeLimitExceeded / CodeLimitRequired / CodeInvalidLimits
        return err
    }
    _ = res.GetEdition()        // Edition
    _ = res.GetExpiration()     // *time.Time（lifetime 为 nil）
    _ = res.GetRemainingDays()  // lifetime 返回 -1（license.PerpetualRemainingDays）
    _ = res.RemainingTime()     // time.Duration
    _ = res.KeyID()             // 验签通过的签名 key_id
    _ = res.DeviceMatched()     // 设备绑定是否满足
    return nil
}
```

### 结果门面与错误码

`ValidationResult` 为只读，推荐使用门面方法而非直接读取字段：

- `RequireFeature(name) error`：功能未授予返回 `CodeFeatureUnavailable`（稳定 wire code 为 `LICENSE_FEATURE_UNAVAILABLE`）；`CodeFeatureDenied` 是指向同一 wire code 的 Go 别名（见下方说明）。
- `CheckLimit(key, current) error`：超限返回 `CodeLimitExceeded`（`LICENSE_LIMIT_EXCEEDED`）；未声明的 key 视为**无限制**。
- `RequireLimit(key, current) error`：`CheckLimit` 的 fail-closed 版本——未声明的 key 返回 `CodeLimitRequired`（`LICENSE_LIMIT_REQUIRED`），`current` 为负返回 `CodeInvalidLimits`，超限返回 `CodeLimitExceeded`。`CheckLimitStrict(key, current)` 语义相同但不含空 key / 负 `current` 保护。
- `GetLimit`、`GetEdition`、`GetExpiration`、`GetRemainingDays`（永久返回 `-1`）、`RemainingTime`、`KeyID`、`DeviceMatched`。

`Manager` 会缓存最近一次成功的结果：用 `Manager.CachedResult()` 免验签查询，用 `Manager.InvalidateCache()` 清除；`Manager.GetDeviceRequestCode(ns)` 委托 `pkg/fingerprint` 生成申请码。

> **`CachedResult` 仅用于诊断。** 校验失败会清空缓存。若许可或强制撤销列表有到期时间，时钟出错时缓存不可用。
> 无时间上限的结果可能不查询时钟就直接返回。每次决定是否放行都应重新运行 `Validate` 或 `LoadAndValidate`。

> **功能门禁错误码说明：** `RequireFeature` 发出的稳定 wire code 是
> `LICENSE_FEATURE_UNAVAILABLE`。Go 源码暴露 `CodeFeatureUnavailable` 与其别名
> `CodeFeatureDenied` 两个标识符，二者指向**同一** wire 字符串——别名仅为让既有调用方
> 继续编译而保留。新的 Go 名不等于新的 wire code；不存在 `LICENSE_FEATURE_DENIED`
> 这个 wire 字符串。

## 错误码

[SDK 错误码](../../pkg/license/errors.go)是稳定的公开契约。先判断 `err`。错误为 nil 或其错误链中没有
`*license.Error` 时，`license.CodeOf(err)` 返回空字符串。CLI 用法和运行错误还可能返回其他类别的错误码。
`CodeFeatureUnavailable` 和 `CodeFeatureDenied` 对应同一个错误码。

- **`LICENSE_OK`** —— 当前操作成功。`inspect` 或 `migrate-check` 成功不能作为放行依据。
- **`LICENSE_FILE_NOT_FOUND`** —— 许可文件路径不存在。*触发：* 首次运行缺少或路径
  错误。*UX：* 引导用户导入/选择许可文件。
- **`LICENSE_FILE_TOO_LARGE`** —— 文件超过 64 KiB 上限。*触发：* 损坏或恶意输入。
  *UX：* 判为无效，要求重新导入。
- **`LICENSE_MALFORMED`** —— 信封/JSON 无法解析或结构非法。*触发：* 文件被截断/
  篡改或类型错误。*UX：* 提示"许可文件无效"，引导重新导入。
- **`LICENSE_UNSUPPORTED_ALGORITHM`** —— 算法未知或与协议、密钥不兼容。*触发：* 算法字段
  错误或被伪造。*UX：* 判为无效。
- **`LICENSE_SIGNATURE_POLICY`** —— 所选策略、协议下限或退役时间拒绝了文件。请核对受信配置，不自动降级。
- **`LICENSE_MIGRATION_DENIED`** —— 核对签发审批记录，比较已验签的新旧授权条款并检查是否更换了密钥标识。
- **`LICENSE_UNSUPPORTED_SCHEMA`** —— 业务格式或外层协议版本不受支持。*触发：* 由不兼容
  的新/旧工具签发。*UX：* 提示升级应用或换取兼容许可。
- **`LICENSE_KEY_UNKNOWN`** —— 信封 `key_id` 不在客户端公钥环内。*触发：* 由应用未
  内置的密钥签发。*UX：* 判为无效，可能是构建/渠道不匹配。
- **`LICENSE_KEY_DISABLED`** —— 密钥被禁用或不满足有效期要求。许可和 v3 撤销列表使用签名载荷内的签发时间，Ed25519 撤销列表使用验证时间。重新签发前先核对有效期设置。
- **`LICENSE_KEY_REVOKED`** —— 密钥环已将该密钥标记为撤销。请使用获得授权的密钥重新签发。
- **`LICENSE_SIGNATURE_INVALID`** —— 对规范化 payload 验签失败。*触发：* payload 被
  篡改或公钥不对。*UX：* 判为无效/伪造。
- **`LICENSE_KEY_ID_MISMATCH`** —— payload 的 `key_id` 与信封/验签密钥不一致。
  *触发：* 被拼接/篡改的许可。*UX：* 判为无效。
- **`LICENSE_INVALID_ENUM`** —— `edition` 或 `license_type` 不在白名单内。*触发：*
  手改或损坏的配置。*UX：* 判为无效。
- **`LICENSE_INVALID_LIMITS`** —— 某个 `limits` 值越界（如为负）。*触发：* 签发配置
  非法。*UX：* 判为无效。
- **`LICENSE_REVOKED`** —— 许可 ID 出现在签名撤销列表中。*触发：* 签发方撤销了该
  许可。*UX：* 提示"许可已被撤销"，引导联系支持/续期。
- **`LICENSE_NOT_YET_VALID`** —— 当前时间早于 `not_before`。*触发：* 激活时间在
  未来，或时钟被回拨。*UX：* 展示激活时间，提示检查系统时钟。
- **`LICENSE_EXPIRED`** —— 已过 `expires_at`（含宽限期，如有）。*触发：* 试用/订阅
  到期。*UX：* 引导续期并展示到期日。
- **`LICENSE_CLOCK_ROLLBACK`** —— 无法取得可信时间，或已配置的防回拨存储检测到超过容忍范围的时钟回拨。拒绝访问并检查时间源。
- **`LICENSE_DEVICE_MISMATCH`** —— 当前设备指纹未被绑定。*触发：* 许可被迁移到另一
  台机器。*UX：* 展示设备申请码，请用户重新绑定。
- **`LICENSE_PRODUCT_MISMATCH`** —— payload 的 `product_id` 与调用方产品不符。
  *触发：* 用于其他产品的许可。*UX：* 判为无效。
- **`LICENSE_PRODUCT_REQUIRED`** —— 校验未限定产品（`ProductID` 为空）且 `Manager`
  未配置 `WithUnscopedProductValidation`。*触发：* 忘记传入产品。*UX：* fail-closed，
  否则可能放行为其他产品签发的许可。
- **`LICENSE_NON_CANONICAL_PAYLOAD`** —— 已签名 payload 携带的字节不是该 payload 的
  规范化编码。*触发：* 被重新编码/篡改的字节。*UX：* 即便签名可验证也判为无效。
- **`LICENSE_VERSION_UNSUPPORTED`** —— 运行版本超出覆盖范围，或存在版本约束却未
  传入/无法解析运行版本。*触发：* 升级超出维护/覆盖窗口。*UX：* 提示购买升级或
  运行受覆盖的版本。
- **`LICENSE_FEATURE_UNAVAILABLE`** —— 所需功能未授予（由 `RequireFeature` 返回，
  无论功能缺失、不足还是结果无效）。*触发：* 门禁了许可未包含的功能。*UX：* 针对该
  功能进行升级/增购提示。
- **`LICENSE_LIMIT_EXCEEDED`** —— 用量计数超过声明的额度（由 `CheckLimit` 返回）。
  *触发：* 如席位数超过 `max_seats`。*UX：* 展示额度并引导升级。
- **`LICENSE_STATE_INTEGRITY_FAILURE`** —— 时钟防回拨状态配置、认证、读取或持久化失败。请先检查存储和完整性。
- **`LICENSE_LIMIT_REQUIRED`** —— 严格额度检查（`RequireLimit` / `CheckLimitStrict`）
  查询了许可未声明的额度 key。*触发：* key 拼写错误或遗漏。*UX：* fail-closed，避免
  未声明额度被静默视为无限制。
- **`LICENSE_REVOCATION_REQUIRED`** —— 缺少满足要求的 schema 2 签名列表，请加载当前有效列表。
- **`LICENSE_REVOCATION_LIST_MISMATCH`** —— 已验签列表的标识与要求不同，请检查更新包。
- **`LICENSE_REVOCATION_STALE`** —— 已签名列表的序号低于配置下限或本地已记录的最高序号。*触发：* 重放旧撤销列表。*UX：* 保留更新的已知状态，拒绝旧
  列表。
- **`LICENSE_REVOCATION_FROM_FUTURE`** —— 列表尚未生效。固定列表的新鲜度检查和强制列表校验严格使用 `issued_at`，普通加载允许时钟偏移。
- **`LICENSE_REVOCATION_EXPIRED`** —— 列表过期或加载时超出 `MaxAge`。固定列表的新鲜度检查和强制列表校验从 `expires_at` 起立即拒绝，普通加载允许时钟偏移。请更新签名列表。
- **`LICENSE_REVOCATION_ROLLBACK`** —— 撤销列表复用了此前见过的 sequence 却携带不同的
  payload 摘要。*触发：* 在已接受的 sequence 上替换内容。*UX：* 拒绝，本地状态不变。
- **`LICENSE_REVOCATION_STATE_INTEGRITY_FAILURE`** —— SDK 防重放存储的状态检查失败，或 CLI 无法锁定、认证或保存签名检查点。恢复前请检查已保存的列表与可信公钥，切勿重置序号下限来绕过错误。

> **向后兼容别名：** `CodeFeatureDenied` 是 `CodeFeatureUnavailable` 的 Go 标识符
> 别名，二者都指向唯一稳定 wire code `LICENSE_FEATURE_UNAVAILABLE`。别名仅为让引用
> `CodeFeatureDenied` 标识符的既有调用方继续编译而保留——它**不是**独立的错误码，
> 也不存在 `LICENSE_FEATURE_DENIED` 这个 wire 字符串。

## 在线激活（后续扩展 / 路线图）

- 注入基于网络的 `TrustedTimeProvider` 获取权威时间。
- 通过签名 OTA 通道下发撤销列表 / 公钥更新。
- 增加设备解绑/重绑接口，便于用户迁移设备。

信任边界与验证顺序见 [`architecture.md`](./architecture.md)；完整威胁模型见
[`../../SECURITY.md`](../../SECURITY.md)。
