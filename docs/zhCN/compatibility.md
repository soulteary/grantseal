# 客户端与签名兼容矩阵

[English](../enUS/compatibility.md) · [项目兼容约定](../../COMPATIBILITY.md) · [密钥管理](key-management.md) · [存量迁移](migration.md)

[软件 v2.0.0 候选版本](v2-readiness.md)默认采用 v1.4.0 引入的 [v3 协议](protocol-v3.md)。
v3 签名输入和已冻结的 [v2 协议](protocol-v2.md) 保持不变，业务载荷都使用 schema 2。
若验证端持有对应可信公钥，且策略允许原签名算法，已有文件无需转换。退役日期由部署方确定。

[v1.5.0](offline-policy.md)新增 `-policy-file` 和列表约束，旧版 CLI 需升级后才能识别。
`migrate-check` 只接受 `require-post-quantum` 或 `require-hybrid`，即便兼容模式设置了 v3 下限也不能用于验收。

## 验证策略

“允许”表示该算法可以进入验证流程。仍需可信且启用的密钥、有效签名，以及适用的许可或撤销列表检查。

| 客户端或策略 | Ed25519 v2 | ML-DSA-44/65/87 v3 | 混合 v3 |
| --- | --- | --- | --- |
| v1.3.0 客户端 | 允许 | 拒绝 | 拒绝 |
| `legacy-only`（v1.4 至 v1.5 默认验证策略） | 允许 | 拒绝 | 拒绝 |
| `legacy-compatible`，限过渡期 | 允许 | 允许 | 允许 |
| `require-post-quantum`（软件 v2 默认验证策略） | 拒绝 | 允许 | 允许 |
| `require-hybrid` | 拒绝 | 拒绝 | 允许 |

## CLI 和 Go 接口迁移

- 生成密钥和签发新授权默认使用 `-algorithm ml-dsa-65`，验证默认使用 `-policy require-post-quantum`。
  运行 `algorithms -json` 查看 `default_algorithm` 和 `default_policy`。
  若只接受 ML-DSA-65，还需设置[算法允许列表](offline-policy.md)。
- `verify` 对许可和传入的撤销列表执行同一策略。`inspect`、`diff` 和 `renew` 输入验证也采用相同的默认策略，
  这三个命令均不授予访问权限。只检查 v2 时传入 `-policy legacy-only`，跨协议对比时使用 `-policy legacy-compatible`。
- 操作旧密钥、签发旧许可时显式选择 `-algorithm ed25519`。续期必须保持原套件。
  v2 续期还需选择 `-policy legacy-only` 或允许 Ed25519 的可信过渡策略。
  经批准从 v2 升至 v3 时使用 `migrate` 并显式指定目标套件。
- 将 Go 导入路径改为 `github.com/soulteary/grantseal/v2/pkg/license` 和
  `github.com/soulteary/grantseal/v2/pkg/fingerprint`。模块默认值为 `license.DefaultAlgorithm`
  和 `license.DefaultPolicyMode`。`NewManager`、`VerifyFile`、`LoadRevocationList` 和
  `LoadRevocationListWithPolicy` 默认要求后量子签名，最后一个函数的策略参数只控制列表约束。
- 已部署的 Ed25519 系统按需向 `WithSignaturePolicy`、`VerifyFileWithPolicy` 或
  `LoadRevocationListWithSignaturePolicy` 传入 `license.SignaturePolicy{Mode: license.LegacyOnly}`。
  仅在受控过渡期使用 `LegacyCompatible`。显式传入空模式或未知模式会拒绝所有文件。
  底层 `Verifier.Verify` 只处理 v2 信封，直接验证文件字节可用 `VerifyDocument` 并指定可信策略。两者均不校验业务授权。
- Go API 的 `MinProtocolVersion`、`AllowedAlgorithms` 和 `RetireAt` 会进一步收紧所选模式。允许列表为 nil 时不附加限制，显式空切片拒绝所有算法。未知算法、密钥冲突、组件缺失和签名格式错误均返回错误。不能根据未经验证的元数据决定信任范围，不允许自动更换算法重试，也不应在 v3 签发失败后自动改发 v2。
- 旧客户端不能从混合签名中单独提取 Ed25519 组件验签。先更新客户端。若过渡期内必须保留单独批准的 v2 许可，应限于已登记的旧设备，跟踪使用并按计划退役。只要部分设备仍信任旧算法，旧算法的风险就依然存在。
