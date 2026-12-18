# 架构

[English](../enUS/architecture.md) | [中文文档](./architecture.md) —— 返回[项目 README](../../README.zh-CN.md)

相关文档：[README](./README.md) · [质量与覆盖率](./quality.md) · [性能](./performance.md) · [安全](../../SECURITY.md)

本文档描述信任边界、传输信封格式、精确的验证顺序、撤销与离线新鲜度，以及设备指纹
方案，内容与 `pkg/license` 和 `pkg/fingerprint` 的代码一致。

## 信任边界

签发端在受信机器上管理私钥并审批订单。`internal/issuer` 负责签发流程，
`internal/suite` 封装标准库签名算法及其复合编码。应用通过 `pkg/license` 使用公钥验签。
验证器从可信更新渠道取得公钥和本地策略。许可证和撤销列表可以经不受信的介质传输。

- **私钥隔离。** 客户端只部署验证代码和公钥。`license-tool` 同时提供签发命令。
  Go 限制 `internal/issuer` 只能由其父目录树内的代码导入。
  CI 检查示例客户端和基准工具的依赖中是否包含该包。
- **不受信输入。** 签名文件通过认证后方可推进对应的防回滚状态。
  默认时钟读取本地系统时间，可用 `WithClock` 接入可信时间源。
- **指纹隐私。** 对外只提供派生指纹或申请码，避免在日志和支持记录中保留原始硬件标识。

## 信封格式

> v2 wire 格式的**规范性、已冻结**机器协议规格——规范化、信封/payload 语法、
> 签名输入、域分隔符、Base64URL/时间戳/整数上限，以及冻结声明——见
> [`protocol-v2.md`](./protocol-v2.md)。本节为摘要；当本节与 `protocol-v2.md`
> 不一致时，以 `protocol-v2.md`（及 golden 测试）为准。

v2.0.0 默认采用 [v3 信封](protocol-v3.md)。签名绑定协议、用途、算法、
密钥标识和完整的 schema 2 规范化业务载荷。混合方案只含一个完整复合签名，
两个组件必须同时验证成功。客户端先固定[接受策略](compatibility.md)。

默认签发的许可含以下六个字段。尖括号内为编码示意。撤销列表的用途为
`"purpose": "revocation"`，使用独立签名域。完整文件见[公开样本](../../pkg/license/testdata/v3/)。

```json
{
  "protocol_version": 3,
  "algorithm": "ML-DSA-65",
  "key_id": "k1",
  "purpose": "license",
  "payload": "<Base64URL(规范化 schema 2 业务载荷)>",
  "signatures": ["<Base64URL(ML-DSA-65 签名)>"]
}
```

显式启用旧协议兼容策略时，v2 许可使用以下 JSON `Envelope`。

```json
{
  "algorithm": "Ed25519",
  "key_id": "k1",
  "payload": "<Base64URL(规范化 payload 字节)>",
  "signature": "<Base64URL(对 v2 签名域及 payload 字节的 Ed25519 签名)>"
}
```

- `payload` 承载排序后的规范化 JSON。验证器针对收到的字节验签，并比对解码后重新规范化的字节。
- `signature` 是 Ed25519 对 v2 许可签名域及规范化载荷的签名。
- `payload` 与 `signature` 都仅按 **URL-safe Base64** 解析；含 `+`/`/` 的标准字母表
  Base64 会被拒绝。
- `ParseEnvelope` 强制 64 KiB 大小上限、使用 `DisallowUnknownFields`、拒绝尾随数据，
  并要求四个字段均非空。

v2 协议的撤销列表使用相应的 `RevocationEnvelope`，包裹一个签名的
`RevocationList{schema_version, list_id, sequence, issued_at, expires_at,
key_id, revoked_license_ids}`。其当前 `schema_version` 为 `2`
（`RevocationSchemaVersion`）；完整字段语法见
[`protocol-v2.md`](./protocol-v2.md) 第 4.4 节。

### 可复现的测试向量

[v3 样本](../../pkg/license/testdata/v3/) 只提供验签公钥。
[v2 跨语言向量](../../pkg/license/testdata/vectors/v2/) 还公开了用于复现签名的
Ed25519 测试种子（`seed_hex`）。任何人都能使用该种子签名，生产环境切勿信任测试密钥。

具体而言，[`pkg/license/canonical_golden_test.go`](../../pkg/license/canonical_golden_test.go)
中的 `TestCanonicalBytesGoldenVectors` 固定了多个 payload 的精确规范化字节序列，因此对
键排序、HTML 转义、数值精度或空值处理的任何改动都会导致该测试失败。

## 验证顺序

1. `Manager.LoadAndValidate` 读取不超过 64 KiB 的文件，获取受信时间，默认要求传入产品标识。
2. 严格解析信封，按可信策略和密钥限定协议、用途及算法，拒绝未启用或已撤销的密钥。
3. 验签后解码载荷。若为 v3，先核对业务 schema。随后检查密钥标识、签发时间窗口和规范化编码。
4. 对签名撤销列表重新检查签名策略。若[强制使用撤销列表](offline-policy.md)，还须核对列表来源、ID、最低序号及当前有效窗口。再检查许可的 schema、字段约束、签发时间、撤销、产品、生效时间、版本和设备，最后判断到期与宽限。
5. 仅当试用或订阅许可通过上述检查且已配置防回拨存储时，检查并更新受信时间状态。最后返回只读结果。

已配置防回拨存储时，时间状态文件损坏会导致 `trial` 和 `subscription` 验证返回
`LICENSE_STATE_INTEGRITY_FAILURE`，验证器保留损坏的文件。`lifetime` 许可跳过该时间
状态检查，仍须遵守密钥撤销、算法停用及强制撤销列表的有效期要求。

## 撤销与离线新鲜度

- **签名与密钥有效期。** `LoadRevocationList` 和 `LoadRevocationListWithPolicy` 默认要求 v3。
  如需兼容旧协议，用 `LoadRevocationListWithSignaturePolicy` 显式指定策略。
  撤销列表使用独立签名域，可使用单独的公钥环。v2 列表按验证时间检查密钥窗口，
  v3 列表和两种协议的许可均按签名覆盖的 `issued_at` 检查。内外密钥标识必须一致，
  列表条目数受 `MaxRevokedIDs` 限制。
- **结构约束。** 不支持的版本返回 `LICENSE_UNSUPPORTED_SCHEMA`。schema 2 要求
  `list_id` 非空、`sequence` 为正、`issued_at` 非零且 `expires_at` 必须存在并严格晚于
  `issued_at`，违反这些约束返回 `LICENSE_MALFORMED`。`WithList` 固定列表 ID 和最低序号。
- **新鲜度。** 加载未固定 ID 的列表时默认允许时钟偏差。使用 `WithList` 后严格按
  `[issued_at, expires_at)` 校验。`MaxAge` 可进一步限制列表年龄。回放归档时可通过
  `WithoutFreshness()` 跳过加载时的新鲜度检查，单设 `RequireFresh: false` 无效。
  `WithRequiredRevocation` 仍要求使用已验签的列表，每次验证都检查列表 ID、最低序号及严格有效窗口。
- **本地防重放。** 配置 `RevocationPolicy.StateStore` 后，SDK 按列表 ID 记录已接受的
  最高序号，即使启用 `WithoutFreshness()` 也会拒绝更低序号（`LICENSE_REVOCATION_STALE`）
  和同序号不同规范内容（`LICENSE_REVOCATION_ROLLBACK`）。未配置存储时 SDK 不保留这段历史。
  CLI 使用 `-revocation-state` 时另行保存[签名列表检查点](offline-policy.md)。
- **撤销状态为单进程写者。** `RevocationStateStore` 的并发保证仅在**单进程内**成立。
  `FileRevocationStateStore` 通过包级按路径锁协调同一进程内共享同一路径的多个实例，但
  **不获取操作系统级文件锁**，因此**不**能保护分处不同进程、写同一状态文件的并发写者。
  该接口是**可插拔后端**：`CheckAndSaveRevocationState` 必须原子地完成整个
  读→分类→写决策，因此多进程/多实例部署应基于具备跨进程可串行化 compare-and-set 的
  存储自行实现（SQLite 的 `UPDATE ... WHERE sequence < ?`、Redis 的 `WATCH`/`MULTI`
  或 Lua、RDBMS 的 `SELECT ... FOR UPDATE`），并保持完全一致的
  stale/rollback/幂等 分类语义。`FileRevocationStateStore` 是参考的单写者实现；
  `NewFileRevocationStateStoreExclusive` 是可选的进程内护栏，在同进程意外重复构造写者时
  fail-closed（由 `Close` 释放），但无法察觉第二个操作系统进程。请部署单一写者进程、
  改用自定义原子后端，或拆分为只读副本加单一写者。竞态时序与三种部署形态详见根目录
  `SECURITY.md`。
- **旧版 schema 1 列表没有防重放机制。** 加载时须允许 Ed25519 v2、保持 `MinProtocolVersion == 0`、
  启用 `RevocationPolicy.AllowLegacyV1Revocation()` 且不固定列表。此类列表无法满足
  `WithRequiredRevocation`。生成时需传入 `-algorithm ed25519 -v1`。协议 v3 始终要求 schema 2。
- **离线新鲜度限制。** 客户端仍然只强制执行它当前持有的列表；没有更新的签名列表就无法
  得知更新的撤销。新鲜度窗口限定持有列表可以陈旧到什么程度，但更新列表的分发在带外进行。

### 路线图字段 / 机制（尚未实现）

以下内容目前**未**实现，特此标注以免有人依赖：

- 签名撤销列表与公钥更新的**在线撤销 / OTA 分发**。*Roadmap。*
- 用于获取权威时间、替代本地时钟的**基于网络的 `TrustedTimeProvider`**。*Roadmap。*
- 用于在机器间迁移许可的**设备重绑接口**。*Roadmap。*

## 设备指纹

指纹版本与签名协议版本独立。`pkg/fingerprint` 对每个值去除首尾空白、转小写并折叠内部空白。
两种方案选取不同的硬件组件。

- **v2（默认）。** `ComputeDefault` 和 `ComputeHMACDefault` 过滤空值和已知占位值，
  按平台优先级选取一个主组件。`RequestCodeDefault` 使用 v2。
- **v1。** `Compute` 和 `ComputeHMAC` 使用所有非空组件，按类别和值排序。`RequestCode` 使用 v1。

两种方案均以产品命名空间和一个 NUL 字节开头，后接用换行符分隔的 `category=value`。
默认摘要为 SHA-256。HMAC 接口传入非空密钥时使用 HMAC-SHA256。`device_ids` 中的值
同时标注方案和摘要算法，例如 `fp:v2:sha256:<hex>`。验证已有绑定须沿用签发时记录的指纹方案，
使用 HMAC 时还须沿用原密钥。指纹用于标识设备，单凭指纹无法认证设备。

- **漂移**在 VM/容器或硬件更换/重装后是预期内的，可能导致 `LICENSE_DEVICE_MISMATCH`；
   请提供重绑 / 支持路径。
- **fail-closed。** 若无可用硬件信息，包会返回 `ErrInsufficientInfo`，绝不伪造随机
   标识。
