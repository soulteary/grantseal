# 安全说明（简体中文）

完整安全策略、信任边界、威胁表与部署检查清单见根目录
[`SECURITY.md`](../../SECURITY.md)；架构与验证顺序见
[`architecture.md`](./architecture.md)。要点：

- v2.0.0 候选版本默认用 ML-DSA-65 签发，验证时默认接受所有受支持的 ML-DSA 套件及两个组件均通过的混合签名。接受 Ed25519 v2 需显式配置兼容策略。详见[算法选择](post-quantum.md)和[审查进度](v2-readiness.md)。
- 从可信软件更新获取公钥及策略，拒绝自动降级。升级密钥、签名算法或撤销策略后重新加载列表。自定义撤销提供方的可信性由应用负责。
- 保护[离线验证策略](offline-policy.md)，在必需的撤销列表到期前完成更新。使用 `-revocation-state` 前先初始化，防止状态文件及锁文件被替换或回退。仅设置固定下限无法记录后续接受的更高序号。
- [迁移](migration.md)要求独立可信台账和最新签名撤销列表。工具无法自行证明台账的来源和时效。签名不能防止终端程序被替换，也不能让离线设备自动获知[密钥退役](key-management.md)。
- 签名提供**来源认证与完整性，而非保密性**——payload 可被读取，切勿在其中放置机密。
- 受信签发机上的 CLI 通过 `internal/issuer` 和 `internal/suite` 签发，客户端**无法 import**；CI 扫描最终发布归档中的密钥材料并强制归档白名单。
- 朴素时钟回拨通过完整性保护的时间高水位线被**检测**，但无法防住 root/admin 级攻击者。状态 HMAC 是**针对普通文件修改的防篡改（tamper-evident），并非安全的密钥存储**：内置密钥可从客户端二进制中逆向还原，因此对于（不在防护范围内的）本地高权限攻击者而言，它在密码学上并非不可伪造。
- 指纹经归一化、加命名空间后再做 SHA-256/HMAC 散列；该散列是**非加密的身份**信号，原始硬件值**不会由 API 返回**；漂移是预期内的——请提供重绑路径。
- `inspect` 仅验签用于**诊断**，不检查时间、设备及产品等业务条件；请以 `verify` / `LoadAndValidate` 为准。
- 离线撤销按顺序区分四个概念：**签名真实性**（始终强制）、**静态结构约束**（schema/`list_id`/`sequence`>0/`issued_at`/`expires_at` 先后次序——始终强制，不受 `WithoutFreshness` 放宽，归为 `LICENSE_MALFORMED`）、**分发新鲜度**（时间相关窗口，`WithoutFreshness` 唯一放宽的一层；客户端只强制它当前持有的列表）、**本地防重放**（按 `list_id` 的高水位 sequence，`WithoutFreshness` 下仍执行）。
- 撤销状态存储为**单进程写者**：`FileRevocationStateStore` 以按路径锁协调同一进程内的实例，但不获取操作系统级文件锁，因此无法保护分处不同进程写同一状态文件的并发写者。请采用三种安全部署形态之一——（1）使用文件存储的**单一写者进程**（可选 `NewFileRevocationStateStoreExclusive`，在进程内重复构造写者时 fail-closed，并由 `Close` 释放）；（2）面向多进程/多实例的**自定义原子后端**（SQLite/Redis/RDBMS，跨进程可串行化的 compare-and-set）；（3）**只读副本 + 单一写者**。该进程内护栏无法察觉第二个操作系统进程；详见根目录 [`SECURITY.md`](../../SECURITY.md#revocation-state-store-concurrency--deployment)。
- `Manager.CachedResult()` **仅**用于历史/诊断/非安全 UI（受信时钟出错时 fail-closed），绝不能作为授权判定；任何当前授权都必须重新运行 `Validate`/`LoadAndValidate`。
- 验证结果只读、验证器 fail-closed；每个受支持入口返回稳定错误而非 panic（CI 持续以 fuzz/race 验证）。
- 离线授权用于**提高伪造/篡改成本**，并非绝对防破解；高价值场景请结合服务端校验。
