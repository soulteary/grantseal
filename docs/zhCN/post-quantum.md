# 离线许可的后量子签名

[English](../enUS/post-quantum.md) · [兼容矩阵](compatibility.md) · [存量迁移](migration.md) · [密钥管理](key-management.md)

**v2.0.0 默认使用 ML-DSA-65 签发。** 默认验证策略允许三个 ML-DSA 参数集和混合签名。
升级步骤与互操作性测试见[升级与验证指南](v2-readiness.md)。选择 ML-DSA-65 时综合考虑了存储成本和安全余量。Go 标准库对一般应用建议使用 ML-DSA-44。部署前应在目标硬件实测。

## 为什么现在规划

今天部署的工控机，十年后可能还在信任同一把公钥。RSA 签名依赖整数分解相关的困难性假设，Ed25519 基于椭圆曲线离散对数问题。未来具备足够能力的量子计算机可能威胁两者。Grantseal 的协议 v2 支持独立 Ed25519 签名，没有 RSA 模式。ML-DSA 基于模格，设计目标是抵抗已知的经典和量子攻击。迁移时间表不能预测量子计算机何时达到相应能力。

AI 可以辅助代码审阅、生成测试用例和盘点设备。关于数学突破的模型输出仍须独立审查和复现。不能据此放行验签失败的文件，或跳过审批停用旧密钥。这里关注的是未来伪造受信记录的风险。签名不加密许可内容，今天拿到文件的人也可以读取。

## 如何选择签名算法

| CLI 名称 | 协议 | 公钥字节数 | 签名字节数 | 适用场景 |
| --- | --- | ---: | ---: | --- |
| `ed25519` | v2 | 32 | 64 | 过渡期内的存量客户端 |
| `ml-dsa-44` | v3 | 1,312 | 2,420 | 传输或存储受限，FIPS 204 安全类别 2 |
| `ml-dsa-65` | v3 | 1,952 | 3,309 | 长期运行的新设备，安全类别 3 |
| `ml-dsa-87` | v3 | 2,592 | 4,627 | 要求安全类别 5，需预留更高的资源预算 |
| `hybrid` | v3 | 1,984 | 3,373 | 过渡期同时要求 ML-DSA-65 与 Ed25519 |

表中为原始字节数。带填充的 Base64URL 编码还会增加约三分之一，另需计算 JSON 和业务字段开销。单份许可仍限制在 64 KiB。参照[性能测试](performance.md)，用最大订单、公钥环和撤销列表实测文件大小、加载和启动耗时。`algorithms` 列出的算法仍受实际构建使用的密码模块限制。

仓库使用 Go 1.27.5。[Go 1.27 新增](https://go.dev/doc/go1.27)的 [crypto/mldsa](https://pkg.go.dev/crypto/mldsa) 在冻结的 Go 密码模块 v1.0.0 中不可用，模块 v1.26.0 及以上支持该包。在实际部署的二进制上检查 `algorithms -json` 中的 `available` 字段。如果目标套件不可用，停止操作并检查构建配置。不得改用 Ed25519 重试。

混合方案使用 RFC 10073 的 `id-MLDSA65-Ed25519-SHA512`，独立生成两套全新组件。一个复合签名中的两部分必须全部通过。Grantseal 在 [v3 信封](protocol-v3.md) 中承载原始复合数据，不提供 X.509 证书服务。ML-KEM 用于密钥建立，无法替代文件签名。本项目未声称通过 FIPS 140 认证。

## 签发并验证测试订单

从干净的仓库根目录执行，使用可信测试签发机。独立示例沿用配置中的 `k1`，实际部署要分配唯一密钥标识，分开管理许可与撤销列表签发密钥。只向客户端分发可信公钥、授权文件和撤销列表。

```bash
go run ./cmd/license-tool algorithms -json
go run ./cmd/license-tool keygen -algorithm ml-dsa-65 -key-id k1 -out-dir ./_keys/pq
go run ./cmd/license-tool lint -algorithm ml-dsa-65 -config examples/issue-config.json -json
go run ./cmd/license-tool issue -algorithm ml-dsa-65 -config examples/issue-config.json \
  -key ./_keys/pq/k1-private.key -out pq.lic
go run ./cmd/license-tool revoke-list -algorithm ml-dsa-65 -key ./_keys/pq/k1-private.key \
  -key-id k1 -list-id acme-app -sequence 1 -ttl 24h -ids lic_demo_revoked -out pq.rev
go run ./cmd/license-tool inspect -policy require-post-quantum -license pq.lic \
  -key-id k1 -pubkey ./_keys/pq/k1-public.key -json
go run ./cmd/license-tool verify -policy require-post-quantum -product acme-app -version 1.4.0 \
  -key-id k1 -pubkey ./_keys/pq/k1-public.key -license pq.lic -revocation pq.rev -json
```

预期结果为 `LICENSE_OK`、`protocol_version: 3` 和 `algorithm: ML-DSA-65`。`inspect` 验证文件来源，供诊断使用。`verify` 还会校验产品、时间、版本、设备及传入的撤销列表。v2.0.0 省略 `-policy` 也会接受此例。v1.5.0 的 `verify` 命令需要显式指定该参数。禁止自动降低策略重试。

## Go 客户端限定算法

导入 `github.com/soulteary/grantseal/v2/pkg/license`。公钥文本取自受信任的软件发布包。下例只允许 ML-DSA-65，未启用撤销检查。使用任何功能前先检查返回的错误。

`Config.Revocation` 可传入撤销提供方。若每次验证都必须使用指定的签名列表，加载时用 `RevocationPolicy.WithList` 固定列表，再通过 `NewManager` 配置 `WithSignaturePolicy`、`WithRevocation` 和 `WithRequiredRevocation`。详见[离线客户端策略](offline-policy.md)。

```go
func verifyOrder(path, trustedPublicKey string) (license.ValidationResult, error) {
    return license.VerifyFileWithPolicy(path, license.Config{
        ProductID: "acme-app", Version: "1.4.0",
        KeyID: "k1", PublicKey: trustedPublicKey,
    }, license.SignaturePolicy{
        Mode: license.RequirePostQuantum, MinProtocolVersion: 3,
        AllowedAlgorithms: []license.Algorithm{license.AlgorithmMLDSA65},
    })
}
```

## 标准与边界

- [NIST FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) 定义 ML-DSA。
- [NIST IR 8547，2026 年 10 月正式版](https://doi.org/10.6028/NIST.IR.8547) 说明迁移规划。
- [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html) 定义复合算法、编码和密钥使用约束。
- [Go crypto/mldsa](https://pkg.go.dev/crypto/mldsa) 说明标准库实现。
- [安全边界](SECURITY.md) 说明客户端被修改、密钥泄漏、时钟失信和离线状态过旧的限制。
