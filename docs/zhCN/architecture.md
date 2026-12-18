# 架构

[English](../enUS/architecture.md) | [中文文档](./architecture.md) —— 返回[项目 README](../../README.md)

相关文档：[README](./README.md) · [质量与覆盖率](./quality.md) · [性能](./performance.md) · [安全](../../SECURITY.md)

本文档描述信任边界、传输信封格式、精确的验证顺序、撤销与离线新鲜度，以及设备指纹
方案，内容与 `pkg/license` 和 `pkg/fingerprint` 的代码一致。

## 信任边界

签发端在受信机器上管理私钥并审批订单。`internal/issuer` 负责签发流程，
`internal/suite` 封装标准库签名算法及其复合编码。应用通过 `pkg/license` 使用公钥验签。
验证器从可信更新渠道取得公钥和本地策略。许可证和撤销列表可以经不受信的介质传输。

关键属性：

- **私钥隔离。** 客户端只 import `pkg/license`；`internal/issuer` 在模块签发端树之外
  不可被 import。CI 扫描最终发布归档确认无密钥材料，并强制归档白名单。
- **不受信输入。** 客户端将许可文件、撤销列表、本地回拨状态文件与系统时钟均视为不受
  信。任何不受信数据在其签名被证明为真之前，都不得改动受信状态（见[验证顺序](#验证顺序)）。
- **指纹隐私。** 原始硬件标识绝不离开 `pkg/fingerprint`，只暴露散列与类别名。

## 信封格式

> v2 wire 格式的**规范性、已冻结**机器协议规格——规范化、信封/payload 语法、
> 签名输入、域分隔符、Base64URL/时间戳/整数上限，以及冻结声明——见
> [`protocol-v2.md`](./protocol-v2.md)。本节为摘要；当本节与 `protocol-v2.md`
> 不一致时，以 `protocol-v2.md`（及 golden 测试）为准。

v2.0.0 候选版本默认采用 [v3 信封](protocol-v3.md)。签名绑定协议、用途、算法、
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

### golden 向量不含私钥

测试套件固定了 **golden 信封向量**——固定的 `(公钥, 规范化 payload, 签名)` 三元组——
并断言验签成功、规范化字节逐字节稳定。这些向量**只嵌入公钥**：验签本身从不需要私钥，
因此私钥永远不会出现在固定数据中。它既记录了传输格式，又能防止规范化被意外改动。
向量清单见[质量文档](./quality.md)。

具体而言，[`pkg/license/canonical_golden_test.go`](../../pkg/license/canonical_golden_test.go)
中的 `TestCanonicalBytesGoldenVectors` 固定了多个 payload 的精确规范化字节序列，因此对
键排序、HTML 转义、数值精度或空值处理的任何改动都会导致该测试失败。

## 验证顺序

1. `Manager.LoadAndValidate` 读取不超过 64 KiB 的文件，获取受信时间，默认要求传入产品标识。
2. 严格解析信封，按可信策略和密钥限定协议、用途及算法，拒绝未启用或已撤销的密钥。
3. 验证签名，核对载荷、密钥标识、签发时间窗口、规范化编码和业务 schema。
4. 若[强制使用撤销列表](offline-policy.md)，先核对签名列表来源、列表 ID、最低序号及有效窗口。检查字段约束、签发时间、撤销、产品、生效时间、版本和设备，再判断到期与宽限。
5. 仅当试用或订阅许可通过上述检查且已配置防回拨存储时，检查并更新受信时间状态。最后返回只读结果。

回拨状态文件损坏时，按 `license_type` fail-closed：`trial`/`subscription` 直接拒绝
（`LICENSE_STATE_INTEGRITY_FAILURE`），且损坏状态**绝不会被静默重置**。与时间无关的
`lifetime` 许可**根本不参与防回拨**——不会为其读取、写入或重置状态文件——因此损坏状态
永远不会拒绝 lifetime 许可（此为刻意设计）。任一失败路径都返回稳定的 `LICENSE_*`
错误码；非法输入对受支持入口返回 error 而非 panic（CI 持续以 fuzz/race 验证）。

## 撤销与离线新鲜度

- 撤销列表独立验签，可使用单独的公钥环。v2 使用验证时间检查密钥窗口，v3 使用签名体内的签发时间。
  `LoadRevocationListWithSignaturePolicy` 同时执行撤销与签名策略。自定义 `RevocationProvider` 由调用方保证可信。
  载荷与信封中的密钥标识必须一致，条目数受 `MaxRevokedIDs` 限制。
- 两种协议的 schema 2 列表在签名体内携带 `list_id`、单调递增的 `sequence`、`issued_at` 与 `expires_at`。
  四个相互独立的属性按顺序分别强制：
  1. **签名真实性** —— 列表确实来自签发方（在专用撤销签名域下按约定算法验签）。
  2. **静态结构约束** —— 由 `validateRevocationV2Static` 在认证之后、任何时间相关检查
     之前**无条件**强制，且不受 `WithoutFreshness` 放宽：`schema_version == 2`、`list_id`
     非空、`sequence > 0`、`issued_at` 非零、`expires_at` 非 nil、`expires_at` 严格晚于
     `issued_at`。任一违反返回 `LICENSE_MALFORMED`。因此即便离线回放归档列表，
     `issued_at`/`expires_at` 的*存在与先后次序*也是硬性要求。
  3. **分发新鲜度**（时间相关）—— `issued_at` 不得超出偏移地处于未来
     （`LICENSE_REVOCATION_FROM_FUTURE`），且列表不得超过 `expires_at` 或早于任意配置的
     `MaxAge`（`LICENSE_REVOCATION_EXPIRED`）。这是**唯一**由
     `RevocationPolicy.RequireFresh`（默认 **true**）控制的层；
     `RevocationPolicy.WithoutFreshness()` 是用于回放归档列表的显式、审慎的关闭途径，
     且*只*放宽这一层。
  4. **本地防重放** —— 客户端按 `list_id` 持久化已接受的最高 `sequence` 作为高水位，
     且即便在 `WithoutFreshness` 下也会执行。sequence 低于上次已接受值的列表会被拒绝
     （`LICENSE_REVOCATION_STALE`）；以相同 sequence 复用但内容不同者按回滚拒绝
     （`LICENSE_REVOCATION_ROLLBACK`）。若本地状态文件被篡改，检查 fail-closed
     （`LICENSE_REVOCATION_STATE_INTEGRITY_FAILURE`）。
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
- **旧版 v1 列表没有防重放机制。** 接受此类文件必须同时启用允许 Ed25519 v2 的签名策略
  和 `RevocationPolicy.AllowLegacyV1Revocation()`，生成时需传入 `-algorithm ed25519 -v1`。
  协议 v3 始终要求 schema 2。
- **离线新鲜度限制。** 客户端仍然只强制执行它当前持有的列表；没有更新的签名列表就无法
  得知更新的撤销。新鲜度窗口限定持有列表可以陈旧到什么程度，但更新列表的分发在带外进行。

### 路线图字段 / 机制（尚未实现）

以下内容目前**未**实现，特此标注以免有人依赖：

- 签名撤销列表与公钥更新的**在线撤销 / OTA 分发**。*Roadmap。*
- 用于获取权威时间、替代本地时钟的**基于网络的 `TrustedTimeProvider`**。*Roadmap。*
- 用于在机器间迁移许可的**设备重绑接口**。*Roadmap。*

## 设备指纹

`pkg/fingerprint` 构建稳定、尊重隐私的设备指纹：

1. **采集**平台硬件标识（Linux/macOS/Windows + 回退）。每个是一个
   `Component{Category, value}`，其中 `value` 未导出，因此原始标识不会通过反射/JSON/
   日志泄露。
2. **归一化**每个值：trim、转小写、折叠内部空白。
3. **规范化**：丢弃空值，按 `(category, value)` 确定性排序，前缀加产品命名空间与一个
   NUL 分隔符，再用 `\n` 连接 `category=value` 行。
4. **散列**：默认 SHA-256；提供密钥时用 HMAC-SHA256（`ComputeHMAC`）。digest 带
   `sha256:` / `hmac-sha256:` 算法标签，整个值再加上带版本的方案前缀 `fp:v<N>:`
   （如 `fp:v1:sha256:<hex>`、`fp:v2:hmac-sha256:<hex>`），因此写入许可证
   `device_ids` 的值自带其由哪一版指纹方案生成的信息。这样版本无关的默认入口
   （`ComputeDefault`）可以继续演进而不会悄悄使已签发的设备绑定失配，同时 plain 与
   keyed、v1 与 v2 输出互不混淆。

属性与注意：

- **与顺序无关、按命名空间隔离。** 规范化形式会对组件排序并包含产品命名空间，因此同
   一设备上的两个产品得到不同指纹，且组件顺序无关紧要。
- **该散列是身份信号，而非机密。** 它提供设备*身份*，而非认证。
- **`RequestCode`** 从指纹派生出简短、大写、按短横线分组的申请码，用于激活/支持流程；
   对同一命名空间+设备是确定性的。
- **漂移**在 VM/容器或硬件更换/重装后是预期内的，可能导致 `LICENSE_DEVICE_MISMATCH`；
   请提供重绑 / 支持路径。
- **fail-closed。** 若无可用硬件信息，包会返回 `ErrInsufficientInfo`，绝不伪造随机
   标识。
