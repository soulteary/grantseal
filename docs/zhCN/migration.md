# 存量许可迁移

[English](../enUS/migration.md) · [算法选择](post-quantum.md) · [兼容矩阵](compatibility.md) · [密钥管理](key-management.md)

## 先核准订单

`migrate` 只将**当前有效的 Ed25519 v2** 许可重新签发为显式指定的 v3 算法。保留 `license_id`、序列号、客户、产品、套餐、功能、额度、设备绑定、原始签发时间、生效时间、到期日、宽限期、版本权益和元数据。业务载荷只改 `key_id`。迁移不续期、不扩权、不重新激活。只要原授权仍满足有效期、设备绑定等要求且信任与撤销状态允许，旧客户端仍可能接受原文件。

签发方应从**独立、最新、已审批**的业务台账取得记录，在受保护的签发环境中生成仅含以下四项的 `ledger.json`。示例中的摘要需替换为真实值。确认原授权和列表的签名密钥仍受信任。
`migrate` 直接使用签发方提供的公钥，不读取设备端的公钥环或退役配置。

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

本例的测试列表 `orders` 目前为序号 3，仅撤销了 `other-id`。签发机将完整撤销集合带到序号 4。
示例为便于复现，使用同一测试密钥签发许可和列表。生产部署应为列表独立签发并指定 `-revocation-keyring`。
最后三条命令演示设备端核对、首次初始化和日常验证。私钥和台账留在签发端。
本例使用独立的测试目录。生产环境请用受保护的本地目录保存 `orders.state` 和 `orders.state.lock`，
为传入的 `next.rev` 另选路径。完成初始化后只使用 `-revocation-state`，每次验证都要指定。
已有状态的设备请跳过 `-init-revocation-state` 初始化步骤，给 `migrate-check` 添加 `-revocation-state orders.state` 做只读比较。
若检查点仍使用 Ed25519，请先[轮换列表签名密钥](offline-policy.md)，再启用目标策略。

```bash
go run ./cmd/license-tool keygen -algorithm hybrid -key-id next -out-dir ./_keys
go run ./cmd/license-tool migrate -license old.lic -source-key-id k1 -pubkey old-public.key \
  -product app -approval ledger.json -revocation current.rev -algorithm hybrid -key-id next -dry-run -json
go run ./cmd/license-tool migrate -license old.lic -source-key-id k1 -pubkey old-public.key \
  -product app -approval ledger.json -revocation current.rev -algorithm hybrid -key-id next \
  -key ./_keys/next-private.key -out new.lic -json
go run ./cmd/license-tool diff -policy legacy-compatible -old old.lic -new new.lic \
  -pubkey old-public.key -new-pubkey ./_keys/next-public.key -json
go run ./cmd/license-tool revoke-list -algorithm hybrid -key-id next -key ./_keys/next-private.key \
  -list-id orders -sequence 4 -ttl 24h -ids other-id -out next.rev
go run ./cmd/license-tool migrate-check -old old.lic -new new.lic -policy-file examples/hybrid-policy.json \
  -pubkey k1=old-public.key -pubkey next=./_keys/next-public.key \
  -revocation next.rev -revocation-list-id orders -min-revocation-sequence 4 \
  -product app -version 1.4.0 -device opaque:acme:device-1 -json
go run ./cmd/license-tool verify -license new.lic -policy-file examples/hybrid-policy.json \
  -pubkey next=./_keys/next-public.key -revocation next.rev -revocation-list-id orders \
  -min-revocation-sequence 4 -init-revocation-state orders.state \
  -product app -version 1.4.0 -device opaque:acme:device-1 -json
go run ./cmd/license-tool verify -license new.lic -policy-file examples/hybrid-policy.json \
  -pubkey next=./_keys/next-public.key -revocation next.rev -revocation-list-id orders \
  -min-revocation-sequence 4 -revocation-state orders.state \
  -product app -version 1.4.0 -device opaque:acme:device-1 -json
```

预检核对签名、产品、台账、撤销状态、时间和输出大小，不读取目标私钥，也不写入许可，因此不能确认目标密钥与输出路径是否可用。确认通过后再重签。缺少审批、摘要不匹配、已撤销、未生效、已到期（**含宽限期**）、列表无效或来源不兼容都会阻止迁移。输出路径必须尚不存在。`renew` 只办理相同算法的订阅续期。

## 设备端验收

`migrate-check` 要求明确绑定旧、新公钥 ID，也可用 `-keyring` 指定两把公钥的签发窗口及撤销状态。
目标策略默认 `require-post-quantum`，也可用 `require-hybrid`。旧文件仅用于核对 v2 签名和业务条款。
若策略设有 Ed25519 退役时间，验收必须在退役前完成。新公钥的签发窗口必须覆盖原始 `issued_at`。

目标 `key_id` 必须与原值不同，其余签名声明须完全一致。两份许可须通过签名校验，新文件和撤销列表须满足目标策略，
设备、产品和版本应与实际运行环境一致。尚未生效、已过期或进入宽限期的许可均不通过。
`status=ready` 表示此次核对成功，输出不包含私钥、完整授权内容或设备指纹。
该报告没有签名，不能作为授权凭据。验收不会更新缓存或防回滚状态。
正式使用时仍须调用 `Validate` 或 `verify`，持续维护[撤销列表与本地状态](offline-policy.md)。

## 长期离线设备如何更新

1. 盘点客户端版本、更新信任根、已装公钥、撤销列表序号、时钟来源、订单标识和维护窗口。先升级验证器与可信更新程序，再下发 v3 文件。
2. 选择少量设备试点，经独立渠道核验新公钥。按设备记录验收结果，单独跟踪数月未联网的设备。
3. 通过经过认证并有版本控制的更新包下发新许可、当前撤销列表和客户端策略。保留防重放状态，预先准备满足同一最低策略的恢复包。异常时停止铺开，恢复到已验证的兼容版本，不重新启用已退役算法。
4. 确认设备已完成替换后再退役旧信任。无法升级的设备需隔离或更换。`migrate` 无法单独停用旧文件。新旧许可沿用同一 ID，按该 ID 撤销会同时撤销两份文件。

## 本地演练恢复流程

在 Grantseal v2.0.0 的仓库根目录运行以下测试。它们使用测试记录和临时状态。
SDK 测试通过注入时钟模拟多年运行，不修改宿主机时间，也无需生产密钥或真实设备。

```bash
go test -count=1 -v ./cmd/license-tool -run '^TestOfflineMigrationDrill$'
go test -count=1 -v ./pkg/license -run '^TestLongTermOfflineDrill$'
```

CLI 测试覆盖签发审批、独立的撤销列表签名密钥和检查点更新。SDK 测试模拟错过维护窗口、
[密钥轮换](key-management.md)、冷启动，并使用另一份绑定设备的订单演练十年维护。
列表过期应拒绝授权。时钟校正后，设备绑定、到期时间和撤销记录仍须生效。

恢复快照前，须通过可信渠道将最近已接受的列表序号保存在**待恢复卷之外**。
演练中，最低可信序号已升至 11，恢复出的序号 10 列表即使签名和日期仍有效也必须被拒绝。
按该下限加载当前列表，重建 Manager，分别验证有效订单和已撤销订单。
若无法独立核实时钟、信任配置或序号下限，停止授权并与签发端核对。
仅靠本地签名无法识别整盘快照回退。
