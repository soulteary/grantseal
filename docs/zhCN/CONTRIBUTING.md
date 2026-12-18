# 贡献指南（简体中文）

完整指南见根目录 [`CONTRIBUTING.md`](../../CONTRIBUTING.md)。

要点：仅使用 Go 1.27.5 标准库；绝不提交私钥；签名逻辑保留在 `internal/issuer` 和 `internal/suite`；
保持验证器 fail-closed 且不 panic；提交 PR 前运行 `gofmt`、`go vet`、`go build`、
`go test -race` 以及 fuzz 目标。

通过 feature/fix 分支提交 PR，禁止直接推送源码到 `main` 或改写历史。通过 CI 和至少一次评审后使用 squash 合并。
单人维护者紧急自行合并时须在 PR 记录原因。PR 不写回报告。
[独立报告工作流](../../.github/GO-REPORTS.md)仅在受测提交仍是默认分支最新提交时，才可写回五份报告和两份质量文档。

保持 [v2](protocol-v2.md) 和 [v3](protocol-v3.md) 签名输入不变。
测试默认接受 v3、显式兼容 v2、签名用途、密钥轮换和迁移。
运行 `go test -count=1 ./cmd/license-tool -run '^Test(PostQuantumDocumentation|OfflineMigrationDrill)$'` 重放中英文命令。测试密钥只在运行时生成。

## 复现 v3 和发布检查

在仓库根目录执行。准备 Python 3.9 及以上版本，确保 `PATH` 中的 OpenSSL 版本至少为 3.5。
在使用 Homebrew 的 macOS 环境中，可先运行 `export PATH="$(brew --prefix openssl@3)/bin:$PATH"`。

```bash
go test ./pkg/license -run '^FuzzV3(License|RevocationList)$' -count=1
python3 pkg/license/testdata/v3/verify.py --live
python3 -B -m unittest discover -s scripts -p 'test_*.py'
```

第一条命令重放 v3 固定用例。第二条命令检查公开样本，并双向验证 Go 与 OpenSSL 分别签发的 v3 许可和撤销列表。
OpenSSL 处理各个签名组件，Python 负责复合编码。请记录 OpenSSL 版本和不支持的操作。详见[审查进度](v2-readiness.md)。
最后一条命令离线检查发布和配方更新逻辑。Python 和 OpenSSL 仅用于测试和发布，Go 运行时保持零第三方依赖。

运行 `go test -count=1 ./pkg/license -run '^TestLongTermOfflineDrill$'` 复现长期离线演练。
本机安装 Git 和 tar，且仓库历史包含 v1.5.0 的提交 `aa6027a` 时，可执行
`python3 -B scripts/check_v1_interop.py` 双向验证新旧 CLI 的五种套件。

## 在目标设备上自检

在仓库根目录构建并运行，或在设备上使用已核验来源且支持 `-policy-file` 的本机二进制。只需 Python 3.8 及以上版本、脚本和五份公开 JSON 样本。不要复制私钥。

```bash
go build -o ./license-tool ./cmd/license-tool
python3 -B scripts/check_offline_device.py --tool ./license-tool --vectors pkg/license/testdata/v3
```

脚本调用 `inspect`，检查五种套件的有效签名、策略拒绝和签名变更，共 16 项，混合签名的两个组件分别测试。通过时返回 `status=passed` 和退出码 0。它不修改系统时间，不检查授权期限、设备绑定和撤销，也不测量性能。维护窗口内仍需在真实设备上用业务许可运行 `verify`。

## 发布恢复与 Homebrew 联动

以下规则适用于已包含[新发布流程](../../.github/workflows/release.yml)的标签。
同一标签的推送和网页发布按顺序运行。只有上次成功运行的记录与标签、提交、发布 ID
及全部文件摘要一致时，才会跳过重复发布。已有文件且记录缺失、过期或不匹配时，流程停止。
先检查现有文件和历史运行记录。手动重建可能覆盖同名资产，确需修复时，
在工作流运行来源和 `tag` 输入框中选择同一个标签。旧标签仍使用当时的工作流。

对最新稳定版，流程会再次核对校验清单摘要，再为 [soulteary/homebrew-tap](https://github.com/soulteary/homebrew-tap)
一起更新 macOS 和 Linux 的四个归档摘要、配方版本及 README 版本表。
有变化时会上传 `grantseal-homebrew.patch`。未配置 `HOMEBREW_TAP_TOKEN` 时，在干净的 tap 分支上应用补丁，
核对两份文件后提交 PR。要自动创建 PR，可配置仅对 tap 仓库有内容和 PR 写权限的同名密钥。
自动合并默认关闭。仅在 tap 允许且维护者希望启用时，将仓库变量 `HOMEBREW_TAP_AUTO_MERGE` 设为 `true`，
流程会针对生成的提交请求 squash 合并。若发布后仅 tap 步骤失败，先核对补丁及已有 PR，
单独处理该步骤，无须重建 GitHub 发布。
重试时，只有分支内容完全一致才会复用已有分支或 PR。已有分支的合并设置保持不变。
