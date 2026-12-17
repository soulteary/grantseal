# 客户端与签名兼容矩阵

[English](../enUS/compatibility.md) · [项目兼容约定](../../COMPATIBILITY.md) · [密钥管理](key-management.md) · [存量迁移](migration.md)

软件版本、外层信封协议和业务载荷版本彼此独立。软件 v1.4.0 增加实验性的 [v3 协议](protocol-v3.md)。它与 [v2 协议](protocol-v2.md) 共用规范化业务载荷 schema 2。软件 v2.0.0 仍属未来规划，尚未预设未来默认算法和旧算法退役日期。

[v1.5.0 开发版](offline-policy.md)新增 `-policy-file` 和列表约束，旧版 CLI 需升级后才能识别。
`migrate-check` 只接受 `require-post-quantum` 或 `require-hybrid`，即便兼容模式设置了 v3 下限也不能用于验收。

## 验证策略

“允许”表示该算法可以进入验证流程。仍需可信且启用的密钥、有效签名，以及适用的许可或撤销列表检查。

| 客户端或策略 | Ed25519 v2 | ML-DSA-44/65/87 v3 | 混合 v3 |
| --- | --- | --- | --- |
| v1.3.0 客户端 | 允许 | 拒绝 | 拒绝 |
| v1.4.0 `legacy-only`，默认验证策略 | 允许 | 拒绝 | 拒绝 |
| `legacy-compatible`，限过渡期 | 允许 | 允许 | 允许 |
| `require-post-quantum` | 拒绝 | 允许 | 允许 |
| `require-hybrid` | 拒绝 | 拒绝 | 允许 |

- 签发用 `-algorithm`，验收用 `-policy`。签发默认仍为 Ed25519。`verify` 对许可和传入的撤销列表执行同一签名策略。`inspect`、`diff` 及 `renew` 的输入验证默认使用 `legacy-compatible`，不能据此授予应用访问权。`renew` 要求源文件和目标采用相同算法。已核准的 v2 升 v3 使用 `migrate`。
- `license.VerifyFile` 和未传策略的 Manager 默认只支持 v2。使用 `VerifyFileWithPolicy` 或 `WithSignaturePolicy` 显式启用 v3。显式传入空模式或未知模式会拒绝所有文件。
- Go API 的 `MinProtocolVersion`、`AllowedAlgorithms` 和 `RetireAt` 会进一步收紧所选模式。允许列表为 nil 时不附加限制，显式空切片拒绝所有算法。未知算法、密钥冲突、组件缺失和签名格式错误均返回错误。不能根据未经验证的元数据决定信任范围，不允许自动更换算法重试，也不应在 v3 签发失败后自动改发 v2。
- 旧客户端不能从混合签名中单独提取 Ed25519 组件验签。先更新客户端。若过渡期内必须保留单独批准的 v2 许可，应限于已登记的旧设备，跟踪使用并按计划退役。只要部分设备仍信任旧算法，旧算法的风险就依然存在。
