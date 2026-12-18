# Grantseal v2.0.0

[English](../enUS/release-notes-v2.0.0.md) · [升级指南](v2-readiness.md) · [兼容矩阵](compatibility.md)

Grantseal v2.0.0 默认使用后量子签名签发和验证离线许可及撤销列表。CLI 与 Go SDK 仅依赖 Go 标准库。软件主版本为 2，默认签名协议为 v3，业务载荷沿用 schema 2。

## 升级后的变化

| 操作 | v1.5.0 | v2.0.0 |
| --- | --- | --- |
| Go 模块 | `github.com/soulteary/grantseal` | `github.com/soulteary/grantseal/v2` |
| 新签名 | Ed25519，协议 v2 | ML-DSA-65，协议 v3 |
| 默认验证策略 | `legacy-only` | `require-post-quantum` |

默认验证策略接受 ML-DSA-44、ML-DSA-65、ML-DSA-87 及混合签名。混合签名的 ML-DSA-65 和 Ed25519 两个组件必须同时通过，轮换时也须同时更换。只接受混合签名时使用 `require-hybrid`。本次升级保持已有文件的签名字节不变。

## 存量部署升级顺序

1. 先升级客户端并部署可信公钥。Go 应用同步更新模块依赖与导入路径，具体命令见[升级指南](v2-readiness.md)。
2. 仅验证 Ed25519 文件时选择 `-policy legacy-only`。新旧文件并行的受控过渡期使用 `-policy legacy-compatible`。确需继续签发旧协议文件时，显式选择 `-algorithm ed25519`。验证失败后禁止自动放宽策略。
3. 按[迁移指南](migration.md)依据已审批的业务记录重新签发有效许可，保留原授权条款和撤销记录。若已保存签名检查点，请先在获准的过渡策略下推进检查点，再收紧策略。
4. 在各设备用 `migrate-check` 验收替换结果，再用 `verify` 或 SDK 判断是否放行。确认相关客户端全部完成迁移后，再停用旧算法。回滚软件时应保留可信策略和列表序号下限。

新部署可直接使用[快速开始](../../README.zh-CN.md#快速开始)。若业务要求强制加载签名撤销列表，需另行配置[离线策略](offline-policy.md)。

## 验证与性能

[验证测试](v2-readiness.md)覆盖 Go 与 OpenSSL 双向签发及验证、五种套件与 v1.5.0 的互操作，以及使用模拟时钟的十年离线演练。[Apple M5 实测](performance.md)中，ML-DSA-65 完整内存验证的五轮 p50 中位数为 113.08 µs，未计入磁盘读取和设备指纹采集。
