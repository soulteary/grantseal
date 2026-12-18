# 离线授权交付

[English](../enUS/delivery.md) · [CLI 用法](./README.md) · [批量签发示例](../../examples/batch.json)

以下命令在签发端的仓库根目录运行。示例使用 ML-DSA-65 测试密钥。
若已按 v2.0.0 的快速开始生成该密钥，可跳过生成步骤。旧 Ed25519 密钥应使用单独的目录。
`renew` 保留原签名套件。除 ML-DSA-65 外，均需显式指定 `-algorithm`，并选择允许该套件的验证策略。
例如，旧版订阅可使用 `-algorithm ed25519 -policy legacy-only`。
如需将有效的 Ed25519 授权迁移到 v3，参阅[迁移指南](migration.md)。
实际交付前，请按订单调整套餐、额度、维护期和到期日。

## 检查订单配置

```bash
go build -o ./license-tool ./cmd/license-tool
./license-tool lint -json -config examples/issue-config.json
./license-tool keygen -key-id k1 -out-dir ./_keys
```

`lint` 与 `issue` 共用签发预检。运行 `lint` 无需私钥，也不会生成授权。
两个命令均支持 `-covered-max-version` 和 `-request`。版本号须符合三段式 SemVer。
版本上下限写反、维护期结束后的可用版本上限低于最低版本、出现未知字段，都会导致预检失败。
仅设置维护版本上限却未设置维护日期等冗余配置会触发警告。

## 绑定设备

实际部署时，客户应用调用 `fingerprint.NewDeviceRequest(productID, namespace)`，
将返回值保存为 JSON，发给签发方。以下演示在同一台机器执行申请和签发，私钥始终留在签发端。
如果设备缺少足够的稳定指纹来源，生成申请会失败。

```bash
./license-tool request -product acme-app -out device.request
./license-tool lint -json -config examples/issue-config.json -request device.request
./license-tool issue -config examples/issue-config.json -request device.request \
  -key ./_keys/k1-private.key -out bound.lic
./license-tool verify -json -license bound.lic -pubkey ./_keys/k1-public.key \
  -product acme-app -version 1.4.0 \
  -device "$(./license-tool fingerprint -namespace acme-app)"
```

申请文件使用独立的 v1 格式，包含 `schema_version`、`product_id`、`product_namespace`
和完整的版本化 `fingerprint`。申请文件未签名，签发方需要对照订单核实并妥善保管。
套餐、功能和额度均由签发方配置。产品不匹配、使用短申请码或配置中已有设备绑定时，导入会失败。
导入成功后生成单设备绑定。运行时应使用同一命名空间计算指纹，默认值为产品 ID。
默认签发的许可采用 v3 信封，业务载荷为 schema 2。

## 批量签发

```bash
mkdir -p examples/out
./license-tool batch -json -manifest examples/batch.json \
  -key ./_keys/k1-private.key -out-dir examples/out/delivery
```

每条记录指定 `config`、可选的 `request` 和唯一的输出文件名 `out`。
输入路径相对于清单所在目录。绑定设备的记录可以写为
`{"config":"issue-config.json","request":"station.request","out":"station.lic"}`。
把申请文件和配置放在清单所在目录或其子目录。同一批次共用一个密钥 ID，
最多 1,000 条，清单最大 1 MiB。省略 `license_id` 时每条自动生成，显式 ID 在批次内不能重复。

输出目录必须尚不存在，父目录须已创建。全部订单通过预检后才会读取私钥。
签发器先写入同级临时目录，完成后统一重命名。如果发布后的父目录同步或摘要输出失败，
重试前先检查目标目录。

## 续期与对比

```bash
./license-tool renew -license examples/out/delivery/subscription.lic \
  -pubkey ./_keys/k1-public.key -key ./_keys/k1-private.key -key-id k1 \
  -expires-at 2100-01-01T00:00:00Z -out examples/out/renewed.lic
./license-tool diff -json -old examples/out/delivery/subscription.lic \
  -new examples/out/renewed.lic -pubkey ./_keys/k1-public.key
./license-tool verify -json -license examples/out/renewed.lic \
  -pubkey ./_keys/k1-public.key -product acme-app -version 1.4.0
```

仅支持订阅续期，允许对已过期的订阅续期。新到期时间必须晚于当前时间和原到期时间。
程序核验原签名，保留授权 ID、序列号、客户、设备、额度、功能和版本条款，更新签发日和到期日。
已经过去的 `not_before` 会被清除，未来的生效日期会保留。续期不会自动延长维护期。
原文件和新文件使用相同的撤销 ID，签发前应核对订单和撤销记录。

轮换密钥时，`renew` 使用原公钥校验，使用新的 `-key` 和 `-key-id` 签发。
执行 `diff` 时通过 `-new-pubkey` 传入新公钥。
差异按顶层字段名排序，每项包含 `field`、`old`、`new`，缺失值用 `null`。
对比成功一律返回 0，无差异时 `changes` 为空数组。对比会校验签名和静态结构。
判断授权能否在目标设备和版本上使用，请执行 `verify`。

## JSON 和退出码

执行 `./license-tool algorithms -json` 可读取 `default_algorithm` 和 `default_policy`。
在 `version`、`verify`、`lint`、`batch`、`diff` 等子命令后首先传入 `-json`，
标准输出会返回单个 JSON 对象，诊断信息写到标准错误。默认保留原文本输出。
有效和宽限状态均返回 `LICENSE_OK`。宽限期内 `remaining_days` 为 0，永久授权为 -1。
失败时输出 `status=invalid` 及已有的 `LICENSE_*` 错误码，其他错误使用 `CLI_USAGE`
或 `CLI_ERROR`。成功和帮助命令返回 0，文件读写、签发运行错误或授权拒绝返回 1，
参数与签发配置错误返回 2。

## 单公钥 Go 接入

导入 `github.com/soulteary/grantseal/v2/pkg/license`，将含 v3 算法标签的完整可信公钥文本传给
`PublicKey`。如果许可证绑定了设备，还要传入 `DeviceFingerprint`。
下例验证产品版本 `1.4.0` 的未绑定授权，未加载撤销列表。
如需强制检查撤销状态，请[为管理器配置 `WithRequiredRevocation`](offline-policy.md)。

```go
func authorize(path, publicKey string) error {
    result, err := license.VerifyFile(path, license.Config{
        ProductID: "acme-app", Version: "1.4.0",
        KeyID: "k1", PublicKey: publicKey,
        EditionFeatures: map[license.Edition][]string{
            license.EditionProfessional: {"core", "robot_control"},
        },
    })
    if err != nil {
        return err
    }
    return result.RequireFeature("robot_control")
}
```

长期运行的服务可把同样的映射传给 `license.WithEditionFeatures`。
指定套餐时会替换它的内置功能，空列表会清除该套餐的默认功能，未指定套餐保留原有默认值。
授权文件中显式签发的功能始终合并。请从受信任的应用配置读取映射，创建选项时会复制一份。
展示最终功能列表请读取 `result.Features()`。CLI 使用内置套餐。
