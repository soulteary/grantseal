# 存量许可迁移

[English](../enUS/migration.md) · [算法选择](post-quantum.md) · [兼容矩阵](compatibility.md) · [密钥管理](key-management.md)

## 先核准订单

`migrate` 只将**当前有效的 Ed25519 v2** 许可重新签发为显式指定的 v3 算法。保留 `license_id`、序列号、客户、产品、套餐、功能、额度、设备绑定、原始签发时间、生效时间、到期日、宽限期、版本权益和元数据。业务载荷只改 `key_id`。迁移不续期、不扩权、不重新激活。旧客户端在信任设置或撤销状态更新前仍可能接受原文件。

签发方应从**独立、最新、已审批**的业务台账取得记录，在受保护的签发环境中生成仅含以下四项的 `ledger.json`。示例中的摘要需替换为真实值。

```json
{
  "approved": true,
  "license_id": "lic_original",
  "payload_sha256": "<64 lowercase hex characters>",
  "revocation_sha256": "<64 lowercase hex characters>"
}
```

- `payload_sha256` 对签发方可信订单记录中原始的**规范化载荷字节**计算，包括原密钥标识。Go 可用 `license.CanonicalBytes` 和 `sha256.Sum256`。不要对整份许可证、Base64 文本或格式化的诊断输出求摘要。
- `revocation_sha256` 对签发方当前签名撤销列表的**完整文件字节**计算，保留空白和换行。列表更新后重新审批。台账缺失、过期或有争议时停止办理。
- JSON 本身没有认证能力。台账的来源、时效、权限与审计由签发方系统保障。禁止仅凭客户传入的文件生成审批记录。若旧密钥疑似泄漏，暂停自动迁移，独立核对订单和撤销记录。

## 预检、重签与验收

示例假设测试签发机已备好 `old.lic`、`k1` 的可信公钥 `old-public.key`、审批文件 `ledger.json` 及 `k1` 签发的 `current.rev`。示例产品为 `app`，版本为 `1.4.0`，原设备业务标识为 `opaque:acme:device-1`。如撤销列表由独立密钥签发，两条迁移命令都应同时提供 `-revocation-key-id` 与 `-revocation-pubkey`。每轮换一次密钥只需生成一次新密钥。预检本身不需要目标私钥。

```bash
go run ./cmd/license-tool keygen -algorithm hybrid -key-id next -out-dir ./_keys
go run ./cmd/license-tool migrate -license old.lic -source-key-id k1 -pubkey old-public.key \
  -product app -approval ledger.json -revocation current.rev -algorithm hybrid -key-id next -dry-run -json
go run ./cmd/license-tool migrate -license old.lic -source-key-id k1 -pubkey old-public.key \
  -product app -approval ledger.json -revocation current.rev -algorithm hybrid -key-id next \
  -key ./_keys/next-private.key -out new.lic -json
go run ./cmd/license-tool diff -policy legacy-compatible -old old.lic -new new.lic \
  -pubkey old-public.key -new-pubkey ./_keys/next-public.key -json
go run ./cmd/license-tool verify -policy require-hybrid -license new.lic -key-id next \
  -pubkey ./_keys/next-public.key -product app -version 1.4.0 -device opaque:acme:device-1 -json
```

预检核对签名、产品、台账、撤销状态、时间和输出大小，不读取目标私钥，也不写入许可，因此不能确认目标密钥与输出路径是否可用。确认通过后再重签。缺少审批、摘要不匹配、已撤销、未生效、已到期（**含宽限期**）、列表无效或来源不兼容都会阻止迁移。输出路径必须尚不存在。`renew` 只办理相同算法的订阅续期。

核对变更后，使用**真实**设备、产品与运行版本复验。最后一条命令仅测试新文件。投入使用前还需按目标策略发布新撤销列表，并带上 `-revocation` 和可信列表公钥验证。迁移保留原 `issued_at`，应单独核实目标公钥的签发时间窗口能否覆盖该日期。无法覆盖时交签发方复核。

## 长期离线设备如何更新

1. 盘点客户端版本、更新信任根、已装公钥、撤销列表序号、时钟来源、订单标识和维护窗口。先升级验证器与可信更新程序，再下发 v3 文件。
2. 选择少量设备试点，经独立渠道核验新公钥。按设备记录验收结果，单独跟踪数月未联网的设备。
3. 通过经过认证并有版本控制的更新包下发新许可、当前撤销列表和客户端策略。保留防重放状态，预先准备满足同一最低策略的恢复包。异常时停止铺开，恢复到已验证的兼容版本，不重新启用已退役算法。
4. 确认设备已完成替换后再退役旧信任。无法升级的设备需隔离或更换。`migrate` 无法单独停用旧文件。新旧许可沿用同一 ID，按该 ID 撤销会同时撤销两份文件。
