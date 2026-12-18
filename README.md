# grantseal

![Grantseal v2.0.0 — Offline software licensing with post-quantum signatures for Go](.github/grantseal-banner.jpg)

[![CI](https://github.com/soulteary/grantseal/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/soulteary/grantseal/actions/workflows/ci.yml) [![Release](https://github.com/soulteary/grantseal/actions/workflows/release.yml/badge.svg)](https://github.com/soulteary/grantseal/actions/workflows/release.yml) [![Go Report Card](./.github/goreportcard.svg)](./.github/goreportcard-report.md) [![Coverage](./.github/coverage.svg)](./.github/go-test-report.md) [![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE) [![Go Version](https://img.shields.io/badge/go-1.27.5-00ADD8.svg)](https://go.dev/)

[English](#english) | [简体中文](#简体中文) — full docs: [English](./docs/enUS/README.md) | [中文文档](./docs/zhCN/README.md) — [Changelog](./CHANGELOG.md)

---

## English

`grantseal` is a Go 1.27.5 library and CLI for **offline software licensing**.
It uses the Go standard library without third-party dependencies. The issuer
signs licenses and revocation lists. The application verifies them locally
using trusted public keys.

**Grantseal v2.0.0 candidate.** New licenses and revocation lists use
[ML-DSA-65](./docs/enUS/post-quantum.md) in [protocol v3](./docs/enUS/protocol-v3.md).
The default policy, `require-post-quantum`, accepts ML-DSA-44, ML-DSA-65,
ML-DSA-87 and the hybrid suite. Both hybrid components must verify.
Independent cryptographic review is still pending. Local performance results
cover Apple M5 on macOS ARM64. See [release readiness](./docs/enUS/v2-readiness.md).

**Upgrading from v1.5.0** · The v1 defaults are Ed25519 and protocol v2.
Upgrade verifiers and [distribute trusted keys](./docs/enUS/key-management.md)
before issuing v3 files. Use `-policy legacy-only` for a v2-only client or
`-policy legacy-compatible` for a controlled overlap. See the
[compatibility matrix](./docs/enUS/compatibility.md),
[offline policy](./docs/enUS/offline-policy.md) and [migration guide](./docs/enUS/migration.md).

Its goal is to **raise the cost of forgery and offline tampering**, not to make
software uncrackable. See [`SECURITY.md`](./SECURITY.md) for the honest threat
model and limits.

### Is grantseal for you?

**A good fit when you:**

- Ship software that must run **offline** or air-gapped and still gate features,
  seats/limits, editions, expiry, or device binding.
- Want licenses that are **cryptographically signed** so a customer
  cannot mint or edit their own.
- Prefer a **zero-dependency** Go library you can embed and audit, with stable,
  machine-readable error codes for your UX.

**Not a fit when you:**

- Need to guarantee software cannot be cracked. A determined attacker can patch
  the client binary to skip verification — inherent to all offline licensing.
- Want a hosted license server, per-request online activation, or metering. This
  library is offline-first; online activation is on the [Roadmap](#roadmap).
- Rely on the system clock being trustworthy against a root/admin adversary.
  Rollback detection catches naive backward jumps, not a privileged attacker.

### Verification checks

| Claim | How you can verify it |
| ----- | --------------------- |
| Zero third-party dependencies | `go.mod` has no `require` block for external modules; build with `go build ./...`. |
| Explicit algorithm policy | `pkg/license/signature_policy.go` restricts acceptable suites. Hybrid verification requires both signatures. |
| Public-key verification | `pkg/license` accepts verification keys. The release workflow checks archive contents against an allowlist. Keep production signing keys on trusted issuer systems. |
| Signed claims | Both protocols authenticate canonical claims with a purpose-specific domain. A malformed file or disallowed suite can be rejected before signature verification. See [architecture](./docs/enUS/architecture.md). |
| Error handling | Check the error before granting access. Use `license.CodeOf(err)` for recognized SDK errors and deny access on unknown failures. |
| Reproducible test vectors | The [v2 fixtures](./pkg/license/testdata/vectors/v2/README.md) include a public test seed. Never use the fixture keys in production. |

### Components

| Package / Command      | Role                                                                 |
| ---------------------- | -------------------------------------------------------------------- |
| `pkg/license` | Client SDK for public-key verification, entitlement checks and optional revocation and clock rollback checks. |
| `pkg/fingerprint`      | Cross-platform device fingerprint (Linux/macOS/Windows + fallback).  |
| `internal/issuer`      | **Issuer-side** private-key logic (keygen, signing, issuing, revocation lists). Isolated via Go `internal/`. |
| `cmd/license-tool`     | Issuance and verification CLI: `keygen`, `public-key`, `lint`, `request`, `issue`, `batch`, `renew`, `diff`, `verify`, `inspect`, `fingerprint`, `revoke-list`, `algorithms`, `migrate`, `migrate-check`, `version`. |
| `cmd/grantseal-bench` | Local benchmark tool built from source. See [performance](./docs/enUS/performance.md). |
| `examples/`            | Client integration & batch-issue config examples. See [`examples/README.md`](./examples/README.md). |

### Quick start

Run these commands in a fresh checkout of this branch. The demo subscription starts at
issuance and expires in 2099. Set your own expiry and maintenance dates before
issuing a real license. The `-version 1.4.0` flag names the licensed application version.

```bash
# Issuer: generate a key pair into a gitignored dir (private key stays local).
# ./_keys is gitignored; never commit a private key.
go run ./cmd/license-tool keygen -key-id k1 -out-dir ./_keys

# Issue a license
go run ./cmd/license-tool issue -config examples/issue-config.json \
  -key ./_keys/k1-private.key -out customer.lic

# Client: verify + policy-validate
go run ./cmd/license-tool verify -license customer.lic -pubkey ./_keys/k1-public.key \
  -product acme-app -version 1.4.0
```

### Offline delivery

Run `go run ./cmd/license-tool lint -json -config examples/issue-config.json`
to check an order without a private key. See the [delivery guide](./docs/enUS/delivery.md)
for device requests, batch issuance, renewal, comparisons and edition overrides.
These commands are available in v1.3.0 and later.

### Minimal client integration

Import `github.com/soulteary/grantseal/v2/pkg/license`. Embed the entire tagged public key from the trusted issuer. Always
branch on the stable error code and provide a recovery path — do not ignore the
error.

```go
func authorize(trustedPublicKey string, seatsInUse int64) error {
    res, err := license.VerifyFile("customer.lic", license.Config{
        KeyID: "k1", PublicKey: trustedPublicKey,
        ProductID: "acme-app", Version: "1.4.0",
    })
    if err != nil {
        switch license.CodeOf(err) {
        case license.CodeExpired:
            // prompt the user to renew; show the expiry date
        case license.CodeDeviceMismatch:
            // show a device request code and ask the user to re-bind
        default:
            // treat as invalid; offer to re-import a license file
        }
        return err
    }

    if err := res.RequireFeature("api"); err != nil {
        // license.CodeOf(err) == license.CodeFeatureUnavailable
        // (CodeFeatureDenied is a Go alias for the same wire code)
        return err
    }
    // Fail-closed seat enforcement: an undeclared "max_seats" limit yields
    // CodeLimitRequired (not silently unlimited). Use CheckLimit instead if you
    // want the lenient "undeclared == unlimited" behavior.
    if err := res.RequireLimit("max_seats", seatsInUse); err != nil {
        // license.CodeOf(err) == license.CodeLimitExceeded / CodeLimitRequired /
        // CodeInvalidLimits
        return err
    }
    return nil
}
```

### Issuer vs. client boundary

- Run `keygen`, `issue`, `batch`, `renew`, `revoke-list` and `migrate` on a trusted issuer system. `keygen` requests mode `0600` for private keys on Unix and requires `-force` to replace existing keys. Restrict access with ACLs on Windows.
- Deploy only trusted public keys and policy to clients. External applications use `pkg/license`. The CLI can run `verify`, `inspect` and `migrate-check` without a signing key. Only `verify` evaluates a license for access.
- The example above uses the default signature policy. To require a signed list or persist clock rollback state, configure a `Manager` with [`WithRequiredRevocation`](./docs/enUS/offline-policy.md) or [`WithRollbackStore`](./SECURITY.md#clock--rollback-limits), respectively.

### What business questions it answers

| Business need | Mechanism | On failure |
| ------------- | --------- | ---------- |
| "Is this license genuine and unmodified?" | Signature over the canonical payload and protocol-specific domain | `LICENSE_SIGNATURE_INVALID` / `LICENSE_MALFORMED` |
| "Has this customer's subscription expired?" | `license_type` time semantics + `expires_at` + grace period | `LICENSE_EXPIRED` / status `grace` |
| "Is this edition/feature allowed?" | Edition defaults unioned with `features`; `RequireFeature` | `LICENSE_FEATURE_UNAVAILABLE` |
| "Are they within seat/usage limits?" | Range-validated `limits`; `CheckLimit` | `LICENSE_LIMIT_EXCEEDED` |
| "Is this running on a licensed device?" | Device binding (`none`/`single`/`multi`) + fingerprint | `LICENSE_DEVICE_MISMATCH` |
| "Is this build within the covered version range?" | `version_constraint` with maintenance/covered ceiling (fail-closed) | `LICENSE_VERSION_UNSUPPORTED` |
| "Has this specific license been revoked?" | Configured signed offline revocation list | `LICENSE_REVOKED` |
| "Did someone roll the clock back to dodge expiry?" | Optional authenticated local rollback state (naive rollback only) | `LICENSE_CLOCK_ROLLBACK` |

### Security model (summary)

- **ML-DSA-65 signing by default.** Ed25519 v2 requires an explicit compatibility policy. PKCS#1v1.5, MD5, SHA-1, ECB and home-grown crypto are forbidden.
- Signature covers the **complete canonical payload** (deterministic sorted-key JSON): it provides **origin authentication and integrity, not confidentiality** — payloads are readable.
- Constant-time comparison (`subtle.ConstantTimeCompare`) for sensitive comparisons.
- Keep production signing keys out of clients, source control, logs, images and test fixtures.
- `limits` range validation, unknown enums rejected, license-file size cap, atomic writes.
- **`license_type` time semantics enforced**: `trial`/`subscription` require `expires_at`; `lifetime` must not carry one and never expires.
- Validation results are **read-only**; the verifier is **fail-closed** and returns a stable error on every supported entry point instead of panicking (continuously fuzz/race verified in CI).

**Limits (by design):** binary patching / reverse engineering, privileged clock
manipulation beyond the rollback heuristic, fingerprint drift, and offline
revocation freshness (a client only knows about revocations in the list it has).
See [`SECURITY.md`](./SECURITY.md) and [`docs/enUS/architecture.md`](./docs/enUS/architecture.md).

### Testing, coverage & performance

CI runs tests on Linux, macOS and Windows, with race detection on Linux.
The v3 tests exercise license and revocation policies for each suite. On macOS,
[the interoperability check](./pkg/license/testdata/v3/verify.py) uses Python
and OpenSSL to verify fixed vectors and fresh CLI output. The Go CLI also
verifies v3 files signed by OpenSSL. The Go client and issuer need neither
test tool at runtime.

- **Coverage** — For `cmd`, `internal` and `pkg`, CI requires 93% overall and 88% per package. PRs also require 90% coverage on changed code. The [coverage report](./docs/enUS/quality.md) derives from the [committed snapshot](./.github/go-test-report.json). Check the candidate's CI run for its own results.
- **Performance** — On Apple M5 with Go 1.27.5, the median of five in-memory validation p50s was 113.08 µs for ML-DSA-65 and 44.79 µs for Ed25519. See the [measurements and commands](./docs/enUS/performance.md).

Verification has distinct cost/side-effect profiles depending on the path:

1. **In-memory authenticity checks** — `Verifier.VerifyDocument` checks the signature and the supplied suite policy. The low-level `Verifier.Verify` accepts only v2 envelopes. Neither grants access.
2. **Full policy validation** — signature verify plus enum/time/device/version
   policy checks against in-memory input.
3. **File load + rollback state persistence** — `Manager.LoadAndValidate` reads
   the license file and may read/write the anti-rollback state file (disk I/O).
4. **Device fingerprint collection** — `pkg/fingerprint` reads platform hardware
   identifiers; cost and availability depend on the host OS.

### Install

`license-tool` supports both issuance and public-key verification. Build the v2 candidate from this checkout with
`go build -o ./license-tool ./cmd/license-tool`. The following distribution
channels install published versions. Check `license-tool version` for the installed release. A plain source build reports `dev`. Use `license-tool algorithms -json` to inspect this candidate's defaults.

**Download a release binary** — grab the archive for your OS/arch from the
[releases page](https://github.com/soulteary/grantseal/releases), extract, and
run `license-tool`.

**Homebrew (macOS / Linux):**

```bash
brew tap soulteary/tap
brew install soulteary/tap/grantseal
```

After installation the `license-tool` command is available globally.

**Docker:**

```bash
docker pull soulteary/grantseal:latest
```

For full Docker usage (issuer keygen/issue and client verify, with private-key
safety notes) see [`docs/enUS/README.md`](./docs/enUS/README.md#install--docker).

### Verify a release (supply chain)

Wait for the [Release workflow](https://github.com/soulteary/grantseal/actions/workflows/release.yml) to finish.
[Verify the selected archive and image](./docs/enUS/README.md#verify-a-release)
against the intended tag before installing. The guide uses a published release as an example.

### Documentation

- Full English guide: [`docs/enUS/README.md`](./docs/enUS/README.md)
- Architecture & envelope format: [`docs/enUS/architecture.md`](./docs/enUS/architecture.md)
- Quality & coverage: [`docs/enUS/quality.md`](./docs/enUS/quality.md)
- Performance & benchmarks: [`docs/enUS/performance.md`](./docs/enUS/performance.md)
- Security policy: [`SECURITY.md`](./SECURITY.md)
- Compatibility policy: [`COMPATIBILITY.md`](./COMPATIBILITY.md)
- Examples: [`examples/README.md`](./examples/README.md)

### Roadmap

- Inject a network-backed `TrustedTimeProvider` for authoritative time.
- Fetch signed revocation lists / public-key updates over a signed OTA channel.
- A device re-binding endpoint so users can move licenses between machines.

---

## 简体中文

`grantseal` 是一套用 Go 1.27.5 纯标准库实现的**离线软件授权**库与 CLI，无第三方依赖。
签发方签署许可证和撤销列表，应用使用可信公钥在本地验证。

**Grantseal v2.0.0 候选版本**默认用 [ML-DSA-65](./docs/zhCN/post-quantum.md) 签发
[协议 v3](./docs/zhCN/protocol-v3.md) 许可和撤销列表。默认验证策略 `require-post-quantum`
允许 ML-DSA-44、ML-DSA-65、ML-DSA-87 及混合签名。混合签名的两个组件必须同时通过。
独立密码学审查仍待完成。本地性能数据来自 Apple M5（macOS ARM64），详见[发布准备情况](./docs/zhCN/v2-readiness.md)。

**从 v1.5.0 升级** · v1 默认使用 Ed25519 和协议 v2。先升级验证端并[下发可信公钥](./docs/zhCN/key-management.md)，
再签发 v3 文件。仅验证旧版文件时显式传入 `-policy legacy-only`，过渡期新旧并行时使用
`-policy legacy-compatible`。参阅[兼容矩阵](./docs/zhCN/compatibility.md)、
[离线策略](./docs/zhCN/offline-policy.md)和[迁移指南](./docs/zhCN/migration.md)。

它的目标是**提高伪造与离线篡改的成本**，而非让软件不可破解。诚实的威胁模型与边界
见 [`SECURITY.md`](./SECURITY.md)。

### 是否适合你？

**适合的场景：**

- 软件需要**离线/隔离网络**运行，同时仍要对功能、席位/额度、版本（edition）、
  到期、设备绑定做门禁。
- 希望授权文件经 **数字签名**，客户无法自行伪造或修改。
- 偏好**零依赖**、可嵌入且可审计的 Go 库，并提供稳定、机器可读的错误码用于 UX。

**不适合的场景：**

- 需要保证软件不被破解。有决心的攻击者可以修改客户端二进制以跳过校验——这是所有
  离线授权固有的局限。
- 需要托管的授权服务器、逐次在线激活或计量。本库以离线为先；在线激活见
  [路线图](#路线图)。
- 依赖系统时钟对抗 root/admin 级攻击者。回拨检测只能捕获朴素的时间回拨，无法防住
  特权攻击者。

### 如何核验

| 主张 | 你如何验证 |
| ---- | ---------- |
| 零第三方依赖 | `go.mod` 无外部模块 `require`；用 `go build ./...` 构建即可确认。 |
| 显式算法策略 | `pkg/license/signature_policy.go` 限制允许的算法。混合签名必须同时通过两项验证。 |
| 公钥验证 | `pkg/license` 使用公钥验签。发布流程按白名单检查归档内容。生产签名私钥应保存在可信签发环境。 |
| 签名覆盖范围 | 两种协议都对规范化载荷签名，按用途分隔签名域。文件格式错误或套件不符合策略时，验证器可以在验签前拒绝文件。见[架构文档](./docs/zhCN/architecture.md)。 |
| 错误处理 | 先检查错误，再决定是否放行。用 `license.CodeOf(err)` 提取已知 SDK 错误码，遇到未知错误也应拒绝访问。 |
| 可复现的测试向量 | [v2 测试向量](./pkg/license/testdata/vectors/v2/README.md)包含公开测试种子。严禁在生产环境使用测试密钥。 |

### 组件

| 包 / 命令 | 职责 |
| --------- | ---- |
| `pkg/license` | 客户端 SDK，负责公钥验签、业务授权校验及可选的撤销和时钟回拨检查。 |
| `pkg/fingerprint` | 跨平台设备指纹（Linux/macOS/Windows + 回退）。 |
| `internal/issuer` | **签发端**私钥逻辑（keygen、签名、签发、撤销列表），通过 Go `internal/` 隔离。 |
| `cmd/license-tool` | 签发与验证 CLI：`keygen`、`public-key`、`lint`、`request`、`issue`、`batch`、`renew`、`diff`、`verify`、`inspect`、`fingerprint`、`revoke-list`、`algorithms`、`migrate`、`migrate-check`、`version`。 |
| `cmd/grantseal-bench` | 从源码构建的本地基准测试工具，见[性能报告](./docs/zhCN/performance.md)。 |
| `examples/` | 客户端集成与批量签发配置示例，见 [`examples/README.md`](./examples/README.md)。 |

### 快速开始

请在本分支的干净工作区根目录执行下列命令。示例订阅从签发时起生效，2099 年到期。
`-version 1.4.0` 指被授权的产品版本。正式签发前，请按合同设置到期日和维护截止日。

```bash
# 签发端:把密钥对生成到 gitignored 目录(私钥留在本地机器)。
# ./_keys 已 gitignore;私钥绝不可提交。
go run ./cmd/license-tool keygen -key-id k1 -out-dir ./_keys

# 签发授权
go run ./cmd/license-tool issue -config examples/issue-config.json \
  -key ./_keys/k1-private.key -out customer.lic

# 客户端:验证 + 策略校验
go run ./cmd/license-tool verify -license customer.lic -pubkey ./_keys/k1-public.key \
  -product acme-app -version 1.4.0
```

### 离线交付

运行 `go run ./cmd/license-tool lint -json -config examples/issue-config.json`
即可在没有私钥的情况下检查订单。[离线交付指南](./docs/zhCN/delivery.md)
包含设备申请、批量签发、续期、差异对比和自定义套餐示例。新增命令从 v1.3.0 开始提供。

### 最小客户端集成

导入 `github.com/soulteary/grantseal/v2/pkg/license`。客户端只内置可信签发端提供的完整带标签公钥。
请检查错误，根据稳定错误码提供恢复路径。

```go
func authorize(trustedPublicKey string, seatsInUse int64) error {
    res, err := license.VerifyFile("customer.lic", license.Config{
        KeyID: "k1", PublicKey: trustedPublicKey,
        ProductID: "acme-app", Version: "1.4.0",
    })
    if err != nil {
        switch license.CodeOf(err) {
        case license.CodeExpired:
            // 引导用户续期，并展示到期日
        case license.CodeDeviceMismatch:
            // 展示设备申请码，请用户重新绑定
        default:
            // 判为无效；引导重新导入许可文件
        }
        return err
    }

    if err := res.RequireFeature("api"); err != nil {
        // license.CodeOf(err) == license.CodeFeatureUnavailable
        // （CodeFeatureDenied 是同一 wire code 的 Go 别名）
        return err
    }
    // 席位配额 fail-closed：未声明 "max_seats" 会返回 CodeLimitRequired（而非静默无限制）。
    // 若需要“未声明即无限制”的宽松语义，请改用 CheckLimit。
    if err := res.RequireLimit("max_seats", seatsInUse); err != nil {
        // license.CodeOf(err) == license.CodeLimitExceeded / CodeLimitRequired /
        // CodeInvalidLimits
        return err
    }
    return nil
}
```

完整库指南见 [`docs/zhCN/README.md`](./docs/zhCN/README.md)，示例见
[`examples/client/main.go`](./examples/client/main.go)。

### 签发端与客户端边界

- 在可信签发环境运行 `keygen`、`issue`、`batch`、`renew`、`revoke-list` 和 `migrate`。`keygen` 在 Unix 上以 `0600` 模式创建私钥，覆盖已有密钥需要 `-force`。在 Windows 上应通过 ACL 限制访问。
- 客户端只需部署可信公钥和策略。外部应用通过 `pkg/license` 验证。CLI 的 `verify`、`inspect` 和 `migrate-check` 均无须签名私钥，其中只有 `verify` 用于判断当前授权是否可用。
- 上例采用默认签名策略。若要强制使用签名撤销列表或持久化时钟回拨状态，请为 `Manager` 分别配置 [`WithRequiredRevocation`](./docs/zhCN/offline-policy.md) 或 [`WithRollbackStore`](./SECURITY.md#clock--rollback-limits)。

### 它能回答哪些业务问题

| 业务需求 | 机制 | 失败时 |
| -------- | ---- | ------ |
| “这份授权是否真实、未被修改？” | 对协议专用签名域及规范化载荷验签 | `LICENSE_SIGNATURE_INVALID` / `LICENSE_MALFORMED` |
| “该客户的订阅是否已到期？” | `license_type` 时间语义 + `expires_at` + 宽限期 | `LICENSE_EXPIRED` / 状态 `grace` |
| “这个版本/功能是否被允许？” | edition 默认功能与 `features` 取并集；`RequireFeature` | `LICENSE_FEATURE_UNAVAILABLE` |
| “是否在席位/用量额度内？” | 带范围校验的 `limits`；`CheckLimit` | `LICENSE_LIMIT_EXCEEDED` |
| “是否运行在被授权的设备上？” | 设备绑定（`none`/`single`/`multi`）+ 指纹 | `LICENSE_DEVICE_MISMATCH` |
| “这个构建是否在覆盖的版本范围内？” | 带维护/覆盖上限的 `version_constraint`（fail-closed） | `LICENSE_VERSION_UNSUPPORTED` |
| “这份具体授权是否已被撤销？” | 已配置的签名离线撤销列表 | `LICENSE_REVOKED` |
| “有人把时钟回拨以规避到期吗？” | 可选的、带完整性保护的本地回拨状态（仅朴素回拨） | `LICENSE_CLOCK_ROLLBACK` |

### 安全模型（摘要）

- **默认使用 ML-DSA-65 签发**。接受 Ed25519 v2 需显式启用兼容策略。禁止 PKCS#1v1.5、MD5、SHA-1、ECB 及自制算法。
- 签名覆盖**完整规范化 payload**（键排序的确定性 JSON）：提供**来源认证与完整性，
  而非保密性**——payload 可被读取。
- 敏感比较使用常量时间比较（`subtle.ConstantTimeCompare`）。
- 生产签名私钥不得进入客户端、源码仓库、日志、镜像或测试数据。
- `limits` 范围校验、拒绝未知枚举、许可文件大小上限、原子写入。
- **强制 `license_type` 时间语义**：`trial`/`subscription` 必须带 `expires_at`；
  `lifetime` 不得带且永不过期。
- 验证结果**只读**；验证器 **fail-closed**，对受支持入口返回稳定错误而非 panic（CI 持续以 fuzz/race 验证）。

**固有边界：** 二进制修补 / 逆向工程、超出回拨启发式的特权时钟篡改、指纹漂移，以及
离线撤销新鲜度（客户端只知道它手中列表里的撤销）。详见 [`SECURITY.md`](./SECURITY.md)
与 [`docs/zhCN/architecture.md`](./docs/zhCN/architecture.md)。

### 测试、覆盖率与性能

CI 在 Linux、macOS 和 Windows 上运行测试，在 Linux 上执行竞态检测。
v3 测试覆盖各套件下授权与撤销列表的验证策略。macOS 上的[交叉验证脚本](./pkg/license/testdata/v3/verify.py)
使用 Python 和 OpenSSL 验证固定样本及 CLI 现场签发的文件，Go CLI 也会验证 OpenSSL 签发的 v3 文件。
签发端和客户端在运行时均无须安装这两个测试工具。

- **覆盖率** — CI 对 `cmd`、`internal` 和 `pkg` 要求总覆盖率至少 93%，各包至少 88%。PR 还要求变更代码覆盖率至少 90%。[覆盖率报告](./docs/zhCN/quality.md)根据[仓库内的快照](./.github/go-test-report.json)生成。候选提交的实测值以对应的 CI 运行为准。
- **性能** — 在 Apple M5、Go 1.27.5 上，五轮内存验证的 p50 中位数为 ML-DSA-65 113.08 µs、Ed25519 44.79 µs。详见[实测数据和复现命令](./docs/zhCN/performance.md)。

验证在不同路径上有各异的开销与副作用：

1. **内存验签** —— `Verifier.VerifyDocument` 校验签名及指定的算法策略，底层 `Verifier.Verify` 只处理 v2 信封。二者均不授予访问权限。
2. **完整策略校验** —— 验签之外再对内存输入做枚举/时间/设备/版本策略校验。
3. **文件读取 + 回拨状态落盘** —— `Manager.LoadAndValidate` 读取许可文件，并可能
   读写防回拨状态文件（涉及磁盘 I/O）。
4. **设备指纹采集** —— `pkg/fingerprint` 读取平台硬件标识；开销与可用性取决于宿主
   操作系统。

### 安装

`license-tool` 同时支持签发与公钥验证。构建 v2 候选版本请在本分支运行
`go build -o ./license-tool ./cmd/license-tool`。以下渠道提供已发布版本，使用前请运行
`license-tool version` 确认发行版本。直接从源码构建时版本显示为 `dev`，请用 `license-tool algorithms -json` 查看候选版的默认策略。

**下载发布二进制** —— 从[发布页](https://github.com/soulteary/grantseal/releases)下载对应
OS/架构的压缩包，解压后运行 `license-tool`。

**Homebrew（macOS / Linux）：**

```bash
brew tap soulteary/tap
brew install soulteary/tap/grantseal
```

安装后即可全局使用 `license-tool` 命令。

**Docker：**

```bash
docker pull soulteary/grantseal:latest
```

完整 Docker 用法（签发端 keygen/issue 与客户端 verify，含私钥安全提示）见
[`docs/zhCN/README.md`](./docs/zhCN/README.md#安装与-docker)。

### 校验发布产物（供应链）

请等待 [Release 工作流](https://github.com/soulteary/grantseal/actions/workflows/release.yml)完成，
安装前按选定标签[校验归档和镜像](./docs/zhCN/README.md#校验发布产物)。指南使用已发布的版本演示。

### 文档导航

- 完整中文指南：[`docs/zhCN/README.md`](./docs/zhCN/README.md)
- 架构与信封格式：[`docs/zhCN/architecture.md`](./docs/zhCN/architecture.md)
- 质量与覆盖率：[`docs/zhCN/quality.md`](./docs/zhCN/quality.md)
- 性能与 benchmark：[`docs/zhCN/performance.md`](./docs/zhCN/performance.md)
- 安全策略：[`SECURITY.md`](./SECURITY.md)
- 兼容性政策：[`COMPATIBILITY.md`](./COMPATIBILITY.md)
- 示例：[`examples/README.md`](./examples/README.md)

### 路线图

- 注入基于网络的 `TrustedTimeProvider` 获取权威时间。
- 通过签名 OTA 通道下发撤销列表 / 公钥更新。
- 增加设备解绑/重绑接口，便于用户迁移设备。
