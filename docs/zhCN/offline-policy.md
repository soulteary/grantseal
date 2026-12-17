# 离线客户端验证策略

[English](../enUS/offline-policy.md) · [兼容矩阵](compatibility.md) · [迁移流程](migration.md) · [安全边界](SECURITY.md)

以下功能计划随 v1.5.0 提供，均需显式启用。先升级验证端，v1.4.x 的命令行工具无法识别新参数。
将策略、公钥、预期列表 ID 和最低序号放入经过认证且有防回退保护的软件或配置更新包。
Grantseal 不对策略文件签名，也无法判断其来源。请与客户提交的许可文件分开管理。
能修改这些可信设置的人可以改变验证结果。

## 选择允许的签名

```json
{
  "mode": "require-post-quantum",
  "min_protocol_version": 3,
  "allowed_algorithms": ["ml-dsa-65", "hybrid"],
  "retire_at": {"ed25519": "2030-01-01T00:00:00Z"}
}
```

示例只允许使用 ML-DSA-65 或混合签名的 v3 许可和 v3 撤销列表。示例中的停用时间由部署方决定，
也限制了旧 Ed25519 许可作为迁移凭据的使用期限。必须同时验证两种签名时，使用[仅允许混合签名的配置](../../examples/hybrid-policy.json)。

| 字段 | 规则 |
| --- | --- |
| `mode` | 必填。可选 `legacy-only`、`legacy-compatible`、`require-post-quantum` 或 `require-hybrid`。 |
| `min_protocol_version` | 可选整数 2 或 3。较低的版本下限不会放宽所选模式。 |
| `allowed_algorithms` | 省略时保留模式和版本允许的所有套件。填写时必须非空、不重复，且逐项符合策略。名称可选 `ed25519`、`ml-dsa-44`、`ml-dsa-65`、`ml-dsa-87` 和 `hybrid`。 |
| `retire_at` | 可选对象，按套件设置带时区的 RFC 3339 时间，小数秒最多九位。可信验证时间到达或超过指定时刻就拒绝对应套件。 |

只接受一个 JSON 对象，包括空白在内最多 16 KiB。未知字段、重复字段、大小写变体、空值及冲突配置均会被拒绝。
Go 结构体允许用空切片拒绝全部算法，JSON 中省略允许列表则保留所选模式和版本允许的套件。
`ed25519` 截止时间只作用于独立的 Ed25519 签名，退役混合套件需单独配置 `hybrid`。

`verify`、`inspect`、`diff`、`renew` 和 `migrate-check` 可指定一次 `-policy-file` 或一次 `-policy`。
二者互斥。文件读取或解析失败时立即停止。策略内容非法返回退出码 2 和 `LICENSE_SIGNATURE_POLICY`，
有效策略拒绝文件返回退出码 1。运行时授权应使用 `verify`。参阅[经过自动测试的命令](migration.md)。

## 绑定撤销列表

在 `verify` 中组合使用 `-revocation next.rev`、`-revocation-list-id orders` 和 `-min-revocation-sequence 4`。
后两个约束在 `verify` 中可成对选用，在 `migrate-check` 中必须提供。列表 ID 必须精确匹配且首尾不能有空白，
最低序号为十进制正整数，范围为 uint64。用独立的 `-revocation-keyring` 限定列表签名人。密钥轮换时保留全部已撤销 ID。

1. 用 `license.ParseSignaturePolicyJSON` 解析可信配置。出现错误就停止。
2. 将 `RevocationPolicy.WithList("orders", 4)` 传给 `LoadRevocationListWithSignaturePolicy`。
   加载器在更新防重放记录前检查已签名的 schema 2 列表标识与序号。启用新鲜度检查时，首次安装也必须满足
   `issued_at <= now < expires_at`。生产环境应保持检查开启。用 `VerifiedRevocationInfo` 读取已认证的列表元数据快照。
3. 向 `NewManager` 传入 `WithSignaturePolicy`、`WithRevocation` 和 `WithRequiredRevocation("orders", 4)`。
   每次 `Validate` 或 `CheckMigration` 都严格复查上述有效窗口，无时钟容差或宽限期，永久许可和归档列表也一样。
   缺失列表、旧版列表和自定义提供方均不满足要求。公钥、策略或列表更新后，重新加载列表并构建管理器。
4. 部署时先用 `CheckMigration` 核对新旧许可的签名及权益，实际授权仍要调用 `Validate`。
   [Go 集成测试](../../pkg/license/offline_policy_test.go)演示了如何拒绝已经撤销的订单。

## 为长期离线设备安排更新

设备曾接受序号 9 的列表，若下限仍为 4，下次运行 CLI 时序号 8 仍可能通过。
CLI 不持久化最高序号，需要在受保护的配置中同步提高下限。Go 应用可另外配置 `RevocationPolicy.StateStore`，
按列表 ID 保存最高序号和摘要。文件状态仅允许一个进程写入，升级时需保留记录并防止恢复旧副本。
配置了状态存储的加载器可能在后续许可校验失败前就更新记录。设备端迁移检查本身不写入记录。

在列表过期前安排更新，给错过维护窗口的设备预留时间。启用该策略后，缺少有效列表的设备必须停止授权。
恢复时下发满足现有策略的新包。妥善保护时钟、撤销列表和策略。离线设备只有在收到更新后才能获知新增撤销。
