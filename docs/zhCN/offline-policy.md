# 离线客户端验证策略

[English](../enUS/offline-policy.md) · [兼容矩阵](compatibility.md) · [迁移流程](migration.md) · [安全边界](SECURITY.md)

v2.0.0 候选版本未指定策略时使用 `require-post-quantum`。该默认值只约束签名算法，
如需强制校验撤销列表，请单独设置列表约束。以下可选功能自 v1.5.0 起提供。
先升级验证端，v1.4.x 的命令行工具无法识别新参数。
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
二者互斥。`migrate-check` 的目标模式仅支持 `require-post-quantum` 或 `require-hybrid`。
文件读取或解析失败时立即停止。策略内容非法返回退出码 2 和 `LICENSE_SIGNATURE_POLICY`，
有效策略拒绝文件返回退出码 1。运行时授权应使用 `verify`。参阅[经过自动测试的命令](migration.md)。

## 绑定撤销列表

在 `verify` 中组合使用 `-revocation next.rev`、`-revocation-list-id orders` 和 `-min-revocation-sequence 4`。
后两个约束在 `verify` 中可成对选用，在 `migrate-check` 中必须提供。列表 ID 必须精确匹配且首尾不能有空白，
最低序号为十进制正整数，范围为 uint64。用独立的 `-revocation-keyring` 限定列表签名人。密钥轮换时保留全部已撤销 ID。

1. 用 `license.ParseSignaturePolicyJSON` 解析可信配置。出现错误就停止。
2. 将 `license.RevocationPolicy{}.WithList("orders", 4)` 传给 `LoadRevocationListWithSignaturePolicy`。
   加载器在更新防重放记录前检查已签名的 schema 2 列表标识与序号。启用新鲜度检查时，首次安装也必须满足
   `issued_at <= now < expires_at`。生产环境应保持检查开启。用 `VerifiedRevocationInfo` 读取已认证的列表元数据快照。
3. 向 `NewManager` 传入 `WithSignaturePolicy`、`WithRevocation` 和 `WithRequiredRevocation("orders", 4)`。
   每次 `Validate` 或 `CheckMigration` 都严格复查列表有效窗口，无时钟容差或宽限期，永久许可和归档列表也一样。
   未提供列表、使用 schema 1 列表或使用自定义提供方均不满足要求。使用 Ed25519 签名的 schema 2 列表还需验证策略明确允许协议 v2。公钥、策略或列表更新后，重新加载列表并构建管理器。
4. 部署时先用 `CheckMigration` 核对新旧许可的签名及权益，实际授权仍要调用 `Validate`。
   [Go 集成测试](../../pkg/license/offline_policy_test.go)演示了如何拒绝已经撤销的订单。

## 在多次 CLI 调用间保存已签名的撤销列表

设备已接受序号 9 的列表，若只设置下限 4，序号 8 仍可能通过。
要识别这种回退，请为每个列表分配独立、受保护的本地路径，参阅[完整迁移演练](migration.md)。
以下状态参数不能混用，均需同时提供待验证列表、列表 ID 和最低序号。

| 操作 | 行为 |
| --- | --- |
| `verify -init-revocation-state orders.state` | 部署时执行一次。仅用当前有效的签名列表初始化，拒绝覆盖已有状态。 |
| `verify -revocation-state orders.state` | 要求已有状态，拒绝序号回退和相同序号下规范化载荷的变化，仅保存序号更高的有效列表。 |
| `migrate-check -revocation-state orders.state` | 只与已有记录比较，不创建或更新文件。正式使用时仍需运行 `verify`。 |

不传状态参数时沿用原有无状态行为。状态文件是完整的签名列表，包含已撤销的 ID，须与待验证的输入文件分开保存。
每次运行都用当前策略和公钥重新核对已保存列表的签名与 ID。已过期或低于新下限的记录仍可用于判断历史序号。
待验证列表必须满足当前时间窗口和最低序号要求。即使新列表撤销了本次验证的许可，验证端也会先记住新序号。
相同序号且规范化载荷相同的列表不会触发重写。

请保留同目录下的空文件 `orders.state.lock`。多个 CLI 进程在本地文件系统上通过它互斥执行。
发生竞争时立即拒绝，可在另一个进程退出后重试。状态或锁文件缺失、异常、无法访问也会返回
`LICENSE_REVOCATION_STATE_INTEGRITY_FAILURE`。初次初始化失败可能留下空锁文件。不要通过删除状态文件重试。
用受保护的本机目录权限或 Windows ACL 限制访问。不要依赖网络共享目录的锁语义。平台缺少锁支持时拒绝启用此选项。

计划从 Ed25519 迁移到 v3 时，在获批的过渡期内通过 `-revocation-keyring` 同时信任新旧列表公钥。
用 `verify` 加上 `-revocation-state orders.state` 和允许两种签名的过渡策略，验证新签发的 v3 列表。
无其他约束时可用 `-policy legacy-compatible`。如需保留算法白名单或退役时间，请用 `-policy-file` 加载获批的过渡配置。
列表 ID 须保持不变，序号须提高，并保留所有仍生效的撤销记录。确认检查点已推进后，再停用旧签名密钥并启用目标策略。
`migrate-check` 只读取检查点。

若密钥已泄漏或历史状态无法验签，应停止授权，独立核对最新序号。通过可信更新提高下限，以新签名列表在新路径重新部署。
切勿为恢复状态重新信任已泄漏的密钥。还要独立防范旧磁盘快照回滚。签名本身无法证明一份列表是最新的。

## 为长期离线设备安排更新

先在各目标架构运行[公开样本自检](CONTRIBUTING.md)。SDK 文件存储与 CLI 状态文件格式不同，不能共用路径。
Go 应用可配置 `RevocationPolicy.StateStore`，
按列表 ID 保存最高序号和摘要。文件状态仅允许一个进程写入，升级时需保留记录并防止恢复旧副本。
配置了状态存储的加载器可能在后续许可校验失败前就更新记录。设备端迁移检查本身不写入记录。

在列表过期前安排更新，给错过维护窗口的设备预留时间。启用该策略后，缺少有效列表的设备必须停止授权。
恢复时下发满足现有策略的新包。妥善保护时钟、撤销列表和策略。离线设备只有在收到更新后才能获知新增撤销。
