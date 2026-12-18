# 质量与覆盖率

[English](../enUS/quality.md) | [中文文档](./quality.md) —— 返回[项目 README](../../README.zh-CN.md)

相关文档：[README](./README.md) · [架构](./architecture.md) · [性能](./performance.md) · [安全](../../SECURITY.md)

下方的覆盖率只适用于[测试报告](../../.github/go-test-report.json)中 `environment.commit` 指定的提交。
查看报告中的 `packages` 可获取完整的实测包列表。CI 运行 `ci-recipes grantseal generate-quality-docs`
检查生成区块，请勿手动修改。

[CI](../../.github/workflows/ci.yml) 固定要求总覆盖率至少为 93%，各包至少为 88%。
PR 的变更代码覆盖率须达到 90%，计算时会额外合入[客户端示例测试](../../examples/client/main_test.go)的覆盖率。
下表中 `examples/client` 一行是旧模板的占位内容，不能用来判断 v2.0.0 的示例测试情况。

在仓库根目录运行以下命令可复现主体包的覆盖率测试。

```sh
go test -race -count=1 -covermode=atomic -coverprofile=coverage.out ./cmd/... ./internal/... ./pkg/...
```

<!-- BEGIN:GENERATED-COVERAGE -->
<!-- 由 ci-recipes grantseal generate-quality-docs 从 .github/go-test-report.json 生成，请勿手工编辑。 -->

## 记录环境

- 提交：`619db589a348ac03af8f74997e3ab985e323335f`
- 生成时间（UTC）：`2026-12-18T07:16:02Z`
- Go 版本：`go1.27.5`
- 操作系统 / 架构：`linux/amd64`

这些值取自 `.github/go-test-report.json` 的 `environment` 字段（唯一的机器可读来源），因此不会与实际运行漂移。

## 总覆盖率

- **总计：** `96.42%` 语句覆盖率（3558/3690）
- 覆盖率门禁（CI）：`93%`（实测总覆盖率向下取整；确保同一提交不会失败于自身门禁）

根 README 的 Coverage 徽章由 CI 基于同一次运行生成。

## 分包覆盖率

| 包 | 覆盖率 |
| -- | ------ |
| `pkg/license` | `96.9%` |
| `pkg/fingerprint` | `97.1%` |
| `internal/issuer` | `94.2%` |
| `cmd/license-tool` | `96.6%` |
| `examples/client` | `0.0%`（示例代码，无测试） |

<!-- END:GENERATED-COVERAGE -->

## 测试矩阵

- **协议与策略** —— [v2.0.0 默认策略与混合密钥轮换](../../pkg/license/v2_defaults_test.go)、
  [v3 互操作向量](../../pkg/license/v3_vectors_test.go)和[与 v1.5.0 双向验证](../../scripts/check_v1_interop.py)。
- **离线迁移** —— [CLI 迁移演练](../../cmd/license-tool/offline_drill_test.go)和[长期离线设备演练](../../pkg/license/long_term_drill_test.go)。
- **规范化** —— 针对 Unicode、HTML 字符、空值、嵌套对象、数值边界的 golden 向量；逐
  字节稳定性。
- **信封解析** —— 重复 key、尾随数据、未知字段、混用 Base64 字母表、大小上限。
- **KeyRing** —— 并发、有效期窗口边界、revoke/disable、nil/错误长度 key。
- **回拨状态** —— 缺失/损坏/截断/超大状态、原子写与权限失败、`lifetime` 与
  `trial`/`subscription` 的策略差异。
- **撤销** —— 过期/未来 `issued_at`、重复 ID、超额列表、错误签名、未知 key。
- **指纹** —— 顺序无关、空组件、namespace/HMAC 隔离、申请码稳定性。
- **版本** —— 预发布/非法字符串、缺 `ProductVersion` 的 fail-closed。
- **结果门面** —— 切片/map 的防御性复制。
- **CLI（`cmd/license-tool`）** —— 各子命令参数错误、退出码、stdout/stderr 分离、
  `issue` 未指定 `-force` 时拒绝覆盖已有文件、不输出敏感信息。

## Fuzz 策略

- Fuzz target（`pkg/license`）：`FuzzParseEnvelope`、`FuzzCanonicalBytes`、
  `FuzzLoadRevocationList`、`FuzzRollbackStateLoad`、[`FuzzSignaturePolicyJSON`](../../pkg/license/policy_fuzz_test.go)、
  `FuzzV3License` 和 `FuzzV3RevocationList`。
- [v3 用例](../../pkg/license/v3_fuzz_test.go) 使用公开固定样本逐一验证各项策略，
  覆盖载荷变动、签名截断及混合签名中任一分量变动。
- 语料与临时 fuzz 文件**不**提交到仓库。

每次提交 PR 或推送到主分支时，CI 对各目标执行短时测试（`.github/workflows/ci.yml` 中的矩阵
job，每个 `-fuzztime=30s`）以确保其可编译、可执行。定时工作流
（`.github/workflows/fuzz-nightly.yml`）会运行更长的 campaign（每 target
`-fuzztime=10m`），并把发现的 crash 语料作为构建产物归档，便于复现。

## 测试文件命名重构（P2 / 可维护性）

以下测试文件是在快速补覆盖率阶段产生的"杂物型"命名（`coverage_*`、
`arms2_*`、`*_more_*`），名字无法告诉维护者其中到底测什么。这**不是质量缺陷**，
而是可维护性事项：**不要为此单独发大改 commit**，以后碰到对应源码时顺手按下表迁移即可。

约定：按**被测源文件**一一对应命名；内部包（`package license`，可测未导出符号）
测试保留 `_internal_test.go` 后缀，外部包（`package license_test`）测试不加后缀。
拆分时若目标文件名已存在（如 `version_internal_test.go`、`revocation_v2_regression_test.go`），
合并进去即可，无需新建。

| 现文件 | 包 | 目标文件（按主题拆分） | 覆盖的主题 |
| ------ | -- | ---------------------- | ---------- |
| `pkg/license/coverage_test.go` | `license_test`（外部） | `envelope_parse_test.go` | 信封解析边界：空、未知字段、尾随数据、重复 key、缺字段、坏 Base64 签名 |
| ↑ | | `keyring_lookup_test.go` | KeyRing：坏 key 长度、空 key_id、未知 key、revoke/disable 优先级、有效期窗口、`KeyIDs()` 排序 |
| ↑ | | `rollback_state_test.go` | 回拨状态：空路径/key、缺失、截断、未知字段、超大、round-trip、错误 key、派生 key、`lifetime` 容错 |
| ↑ | | `revocation_load_test.go` | 撤销列表加载：错误 key_id、坏签名、去重、`StaticRevocation` nil 安全 |
| ↑ | | `result_facade_test.go` | 结果门面：`Features()`/`Limits()`/`ExpiresAt()` 防御性拷贝 |
| ↑ | | `version_validate_test.go` | 经公开 `Manager.Validate` 的版本 fail-closed（缺版本、预发布、不可解析） |
| `pkg/license/arms2_internal_test.go` | `license`（内部） | `version_internal_test.go`（已存在，合并） | `parseVersion`/`parseNumericID` 分支（`TestParseVersionAndNumericArms`） |
| ↑ | | `strictjson_internal_test.go` | `decodeStrictJSON`/`rejectDuplicateKeys` 直连分支（`TestStrictJSONDirectArms`） |
| ↑ | | `device_check_internal_test.go` | `checkDevice` 的空指纹/无效模式分支（`TestCheckDeviceArms`） |
| ↑ | | `revocation_validation_internal_test.go` | v2 静态不变量、freshness、`classifyRevocationTransition`、`signedRevocation` nil 安全（`TestValidateRevocationV2StaticArms`/`TestCheckRevocationFreshnessArms`/`TestSignedRevocationIsRevokedNil`/`TestClassifyRevocationTransitionNilNext`） |
| ↑ | | `manager_loadvalidate_internal_test.go` | `LoadAndValidate` 的 size-cap/not-found/委派分支（`TestLoadAndValidateArms`） |
| `pkg/license/coverage_more_internal_test.go` | `license`（内部） | `errors_internal_test.go` | `Error()`/`Unwrap()`/`Is()`/`CodeOf` 分支（`TestError*`/`TestCodeOfNonLicenseError`） |
| ↑ | | `model_validate_internal_test.go` | enum `Valid()` 默认分支、`validateStatic` 各分支：身份/枚举/limits/时间语义/设备绑定（`TestEnumValidDefaultArms`/`TestValidate{Static,Identity,Enums,LimitsRange,TimeSemantics}Arms`） |
| ↑ | | `manager_clock_internal_test.go` | `WithClockSkew`、`clockSkewDefault` env、时钟不可用 fail-closed、`Inspect` 解析错误及未配置算法停用时间时的时钟回退、`CachedResult`（`TestWithClockSkewIgnoresNonPositive`/`TestClockSkewDefaultEnv`/`TestValidateFailsClosedOnClockError`/`TestInspect*`/`TestCachedResultClockFailClosedAndStale`） |
| ↑ | | `verifier_internal_test.go` | nil verifier/ring/envelope、坏算法、坏签名长度（`TestVerifyNilAndConfigErrors`/`TestVerifyBadSignatureLength`） |
| ↑ | | `keyring_policy_internal_test.go` | `CheckKeyPolicy` 的 revoked/disabled/window 分支（`TestCheckKeyPolicyArms`） |
| ↑ | | `strictjson_internal_test.go`（同上，合并） | `DecodeStrictJSON` 的数组/嵌套对象/非法 key/重复 key 分支（`TestStrictJSONArmsDirect`） |
| `cmd/license-tool/cli_more_test.go` | `main`（内部，非 `main_test`） | `cli_verify_test.go` / `cli_issue_test.go` / `cli_revoke_test.go` / `cli_inspect_test.go` / `cli_keys_test.go` | 按子命令拆分：verify / issue / revoke-list / inspect / keygen+publickey+fingerprint 与 write helper |
| `internal/issuer/issuer_more_test.go` | `issuer_test` | `keys_test.go` / `sign_test.go` / `issue_test.go` / `revocation_test.go` | 按能力拆分：密钥生成/编解码/写文件、签名、签发、构建撤销列表 |

> 落地建议：每次因功能改动而修改上述某个源码时，把该源码对应的测试从杂物文件里
> 剪切到新命名文件，逐步清空 `coverage_*` / `arms2_*` / `*_more_*`，最终删除空壳文件。
> 迁移时保持测试逻辑不变，并同步更新上表。
>
> 注意共享 helper：`coverage_more_internal_test.go` 顶部的 `errClock` / `internalSigner` /
> `testInternalSigner` / `ringWithInternal` / `basePayloadFor` / `issueInternalEnvelope` /
> `issueInternal` 被 verifier/manager 等多组测试共用；拆分时把它们集中放到一个
> `internal_helpers_test.go`（或就近的 `manager_clock_internal_test.go`），避免重复定义或编译期未使用报错。
