# 安全说明（简体中文）

完整安全策略、信任边界、威胁表与部署检查清单见根目录
[`SECURITY.md`](../../SECURITY.md)；架构与验证顺序见
[`architecture.md`](./architecture.md)。要点：

- v2.0.0 候选版本默认用 ML-DSA-65 签发，验证时默认接受所有受支持的 ML-DSA 套件及两个组件均通过的混合签名。接受 Ed25519 v2 需显式配置兼容策略。详见[算法选择](post-quantum.md)和[审查进度](v2-readiness.md)。
- 从可信软件更新获取公钥及策略，拒绝自动降级。升级密钥、签名算法或撤销策略后重新加载列表。自定义撤销提供方的可信性由应用负责。
- 保护[离线验证策略](offline-policy.md)，在必需的撤销列表到期前完成更新。使用 `-revocation-state` 前先初始化，防止状态文件及锁文件被替换或回退。仅设置固定下限无法记录后续接受的更高序号。
- [迁移](migration.md)要求独立可信台账和最新签名撤销列表。工具无法自行证明台账的来源和时效。签名不能防止终端程序被替换，也不能让离线设备自动获知[密钥退役](key-management.md)。
- 签名提供**来源认证与完整性，而非保密性**——payload 可被读取，切勿在其中放置机密。
- 生产签名私钥保留在签发端。外部客户端使用 `pkg/license` 和可信公钥。CI 按白名单检查发布归档。[v2 测试种子](../../pkg/license/testdata/vectors/v2/README.md)已公开，生产环境严禁信任对应的测试密钥。
- `WithRollbackStore` 为试用和订阅许可启用时钟回拨检测。应用提供 HMAC 密钥。高权限用户可能提取内置密钥、删除状态或恢复曾经有效的旧快照。
- 默认指纹方案为 v2。已有设备绑定应沿用原指纹方案。散列后的标识仍可用于关联设备，应提供重绑流程。
- `inspect` 执行签名策略并输出载荷，供诊断使用。请用 `verify` 或 `LoadAndValidate` 判断授权，再单独核对功能与额度。
- 默认不强制要求撤销列表。`WithoutFreshness` 只跳过加载时的新鲜度检查，仍检查格式、结构、指定的列表约束和已配置的防重放状态。`WithRequiredRevocation` 要求已验签的 schema 2 列表，每次使用均检查标识、序号下限和 `issued_at <= now < expires_at`，永久许可也不例外。
- 撤销状态存储为**单进程写者**：`FileRevocationStateStore` 以按路径锁协调同一进程内的实例，但不获取操作系统级文件锁，因此无法保护分处不同进程写同一状态文件的并发写者。请采用三种安全部署形态之一——（1）使用文件存储的**单一写者进程**（可选 `NewFileRevocationStateStoreExclusive`，在进程内重复构造写者时 fail-closed，并由 `Close` 释放）；（2）面向多进程/多实例的**自定义原子后端**（SQLite/Redis/RDBMS，跨进程可串行化的 compare-and-set）；（3）**只读副本 + 单一写者**。该进程内护栏无法察觉第二个操作系统进程；详见根目录 [`SECURITY.md`](../../SECURITY.md#revocation-state-store-concurrency--deployment)。
- `Manager.CachedResult()` 仅供诊断。有时间上限的缓存项在时钟出错时不可用。每次授权都应重新执行 `Validate` 或 `LoadAndValidate`，出现任何错误都应拒绝访问。
- 离线授权用于**提高伪造/篡改成本**，并非绝对防破解；高价值场景请结合服务端校验。
