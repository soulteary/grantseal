# Grantseal v2.0.0 发布候选版审查记录

[English](../enUS/v2-readiness.md) · [协议 v3](protocol-v3.md) · [迁移步骤](migration.md) · [兼容性](compatibility.md)

本分支用于开发软件 v2.0.0。开始工作时最新正式版为 v1.5.0。外部独立密码学审查尚待完成，下文记录可复核的工程证据和未覆盖的范围。

## 默认值与兼容性决策

Go 模块路径为 `github.com/soulteary/grantseal/v2`。升级时同时调整依赖声明和导入路径。继续使用 v1 模块的应用保留原有默认值。正式标签发布前，可以在与候选版源码目录相邻的新测试目录中使用本地替换，交付前移除此替换。

```sh
go mod init example.org/grantseal-check
go mod edit -require=github.com/soulteary/grantseal/v2@v2.0.0
go mod edit -replace=github.com/soulteary/grantseal/v2=../grantseal
go list github.com/soulteary/grantseal/v2/pkg/license
```

- 默认用 ML-DSA-65 签发。验证许可和签名撤销列表时默认要求后量子签名。若只接受 ML-DSA-65，请再设置算法允许列表。混合签名的两个分量必须同时有效。
- 仅接受旧协议时使用 `-policy legacy-only`。经批准的过渡期使用 `-policy legacy-compatible`。继续签发旧协议时显式设置 `-algorithm ed25519`。导入旧公钥或读取旧许可不会自动放宽策略。
- `VerifyFile`、`NewManager`、`LoadRevocationList` 和 `LoadRevocationListWithPolicy` 使用新默认值。过渡期通过 `VerifyFileWithPolicy`、`WithSignaturePolicy` 和 `LoadRevocationListWithSignaturePolicy` 明确选择策略。底层 `Verifier.Verify(*Envelope, ...)` 仅处理冻结的协议 v2 类型。实际授权仍须执行 `Manager.Validate`。
- 按[迁移指南](migration.md)完成演练。新密钥的签发窗口应覆盖原许可的签发时间。软件回滚时保留全部撤销记录和独立可信的最低序号。禁止自动降低序号、重新初始化丢失的状态或开启传统签名兼容模式。

## 密码学实现审查

本次核对的[验证和基准代码提交](https://github.com/soulteary/grantseal/commit/8fdd88c1ba6526d3bf01285890d08f0069d14031)可供复核，最终审查还应对照待发布提交检查后续差异。以下命令使用 Go 1.27.5 和 Python 3。最后一条还需要支持 ML-DSA 和 context-string 的 OpenSSL。

```sh
go test -count=1 ./internal/suite -run '^TestRFC(8032|10073AppendixE)$'
go test -count=1 ./pkg/license -run '^Test(PostQuantumInteropVectors|V2ModuleDefaults|HybridRotationReplacesBothComponents|EnvelopeV3StrictGrammar)$'
go test -race -count=3 ./pkg/license -run '^TestLongTermOfflineDrill$'
go test -count=1 ./cmd/license-tool -run '^Test(OfflineMigrationDrill|CLIDefaultSuite|CLILegacyRequiresExplicitSelection)$'
python3 -B scripts/check_v1_interop.py
python3 -B pkg/license/testdata/v3/verify.py --live
```

| 审查范围 | 复核依据与边界 |
| --- | --- |
| 算法实现 | 对照 [Go 适配层](../../internal/suite/)、[FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)、[RFC 8032 第 7.1 节](https://www.rfc-editor.org/rfc/rfc8032.html#section-7.1)、[RFC 10073 附录 E](https://www.rfc-editor.org/rfc/rfc10073.html#appendix-E)核对参数长度、独立 ML-DSA 空上下文和算法不可用时的拒绝行为。 |
| 混合签名 | 按 [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html) 第 2 至 4、6、9.3 节核对标签、上下文、签名输入、组件顺序和密钥独立生成。[密钥注册](../../pkg/license/verification_key.go)会拒绝在同一 ID 下仅替换一个分量。跨设备和已移出密钥环的历史密钥仍需签发端台账管理。 |
| 协议 | 核对[签名封装](../../pkg/license/envelope_v3.go)、[许可](../../pkg/license/verifier.go)和[撤销列表](../../pkg/license/revocation.go)的用途、套件、密钥标识、规范编码一致性、资源上限和状态更新前的时间及策略校验。 |
| 独立算法实现交叉验证 | 本机 macOS ARM64 的 OpenSSL 3.6.3 和 4.0.3 分别通过[双向测试](../../pkg/license/testdata/v3/verify.py)。每轮验证 10 份固定文件、8 份 Go 新签文件和 8 份 OpenSSL 新签文件，Go 另拒绝 24 个错误签名。Python 编排混合签名和部分规范化字段，未测试独立的完整混合签名提供方，也没有形式化证明。 |
| 客户端回滚 | [双版本测试](../../scripts/check_v1_interop.py)从 v1.5.0 固定提交和当前源码构建两代 CLI，需本地 Git 历史和 tar。各自使用明确策略验证另一方签发的许可和撤销列表，另测候选版五种默认判断。25 项检查仅验证互操作性，部署时仍须保留可信策略。 |
| 长期离线运行 | [长期测试](../../pkg/license/long_term_drill_test.go)使用模拟可信时间，覆盖原订阅到期、双角色密钥轮换与重叠、旧快照、时钟恢复，以及另一笔独立十年期设备授权的年度冷启动。没有经历真实十年运行，也未验证硬件单调存储。 |

**外部独立审查待完成。** 报告应记录审查人及其独立性、精确提交、工具链、范围、向量来源、测试输出、发现、修订提交和复测结论。审查后应重新核对密钥处理、验证路径及状态管理的变动。项目不宣称已获认证或第三方背书。

## 本地性能

[实测数据与原始样本](performance.md)仅代表本机 Apple M5，不含文件读写和设备指纹采集。测试密钥在临时目录或内存中生成。外部审查材料应排除生产种子、私钥和客户文件。
