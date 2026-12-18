# 签发密钥与客户端信任管理

[English](../enUS/key-management.md) · [算法选择](post-quantum.md) · [迁移](migration.md) · [兼容矩阵](compatibility.md)

## 生成、保管与分发

1. 在受控签发机上用 `license-tool keygen -algorithm ml-dsa-65 -key-id pq1 -out-dir ./_keys` 或经批准的其他算法生成密钥。每把密钥按用途分配独立 `key_id`。v3 标识长度为 1 至 128 个 ASCII 字符，首字符为字母或数字，其余还可使用下划线、短横线和英文句点。
2. 混合密钥的两套组件须同时独立生成，终身专用于同一复合密钥。禁止复用已部署的 Ed25519 密钥，也不能拆出 ML-DSA 组件单独签名。即使沿用相同 ID，公钥环也会拒绝只替换一个组件。请另行记录历次密钥和其他环境中的密钥，防止跨环境或跨轮次复用。
3. 种子文件及备份具备完整签发能力。文件经过编码，**没有加密**。按最小权限保管，加密备份并演练恢复。CLI 从文件读取密钥，接入硬件安全模块或隔离签名服务需另行集成。私钥不得出现在源码、日志、支持包、镜像和客户端。
4. 通过受信的软件包或信任更新分发公钥。独立核验公钥及策略来源。v2 的 Ed25519 公钥沿用无标签、带填充的 Base64URL。v3 使用 `grantseal-public-v3:<协议算法标识>:<带填充的 Base64URL>`。将完整文本交给 `KeyRing.AddEncodedKey`。

## 设置过渡截止时间

下例使用 `time` 和 `github.com/soulteary/grantseal/v2/pkg/license`，传入带标签的 ML-DSA-65 公钥及经批准、非零的 UTC 截止时间。示例只安装 `pq1`。如果计划新旧并行，在构造 Manager 前将独立核验过的 Ed25519 公钥按原 ID 加入公钥环。仅放宽策略不会增加可信公钥。

```go
func newClient(pub string, retireEd time.Time) (*license.Manager, error) {
    ring := license.NewKeyRing()
    if err := ring.AddEncodedKey(license.KeyEntry{KeyID: "pq1", Enabled: true}, pub); err != nil {
        return nil, err
    }
    policy := license.SignaturePolicy{
        Mode: license.LegacyCompatible,
        AllowedAlgorithms: []license.Algorithm{license.AlgorithmEd25519, license.AlgorithmMLDSA65},
        RetireAt: map[license.Algorithm]time.Time{license.AlgorithmEd25519: retireEd},
    }
    return license.NewManager(ring, license.WithSignaturePolicy(policy)), nil
}
```

- 两种协议的许可证及 v3 撤销列表均用**签名体内的签发时间**检查 `NotBefore` 和 `NotAfter`。v2 撤销列表保持历史行为，使用**验证时间**。迁移保留原始签发时间。
- `RetireAt` 根据受信验证时间判断，**从截止时刻起**拒绝对应算法，包括历史许可和永久许可。密钥泄漏或停用后，应在所有相关公钥环中标记撤销或禁用。策略更新时重新构造 Manager 并重新加载撤销列表。
- 撤销列表可以使用独立公钥环。通过 `license.LoadRevocationListWithSignaturePolicy(ring, data, now, revocationPolicy, signaturePolicy)` 传入预期算法策略、当前受信时间及持久化防重放状态，确认无误后再安装。自定义 `RevocationProvider` 属于受信依赖，Manager 无法核实它如何认证输入。列表过期、密钥或策略改变时及时刷新。
- 升级期间保留每个 `list_id` 已接受的最高序号。内容变化时增加序号。仅凭已有许可，离线设备无法得知密钥刚刚泄漏。

## 计划轮换离线签名密钥

1. 通过可信更新分别下发许可和撤销列表的新公钥，各自使用新 ID。安排新旧公钥并行期，
   确认签发时间符合各自的生效窗口，尤其要检查迁移后保留的原签发时间。
2. 用新撤销密钥签发新列表，保持列表 ID，递增序号并保留全部仍生效的撤销记录。
   在新旧密钥均可信时验证新列表，推进[本地检查点](offline-policy.md)。
3. 重启验证端，确认当前策略和最新列表可用。停止用旧密钥签发。
   在受影响的设备全部确认完成替换前，保留验证旧订单所需的公钥。
   关闭签发窗口不会撤销此前有效签发的许可。
4. 切换后，恢复包须支持当前公钥、算法退役时间及最低序号。
   演练[快照恢复](migration.md)时保持这些约束。

## 泄漏处置

暂停签发和迁移，封存相关审批记录，核对受影响的 ID，分发经认证的信任更新。混合密钥任一组件泄漏都应整体更换。仅对独立核准的订单补发，确认设备更新后按保留规则退役、销毁被替换的私钥。历史审计公钥与在线使用的信任集应分开管理。
