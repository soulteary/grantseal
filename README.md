# grantseal

![](.github/grantseal-banner.jpg)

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

### Evidence, not slogans

| Claim | How you can verify it |
| ----- | --------------------- |
| Zero third-party dependencies | `go.mod` has no `require` block for external modules; build with `go build ./...`. |
| Explicit algorithm policy | `pkg/license/signature_policy.go` restricts acceptable suites. Hybrid verification requires both signatures. |
| Private keys never link into a client | Clients import `pkg/license`; issuer operations use `internal/issuer` and `internal/suite`. CI scans the final release archives for key material and enforces an archive allowlist. |
| Signature covers the whole payload | Deterministic canonical JSON is signed verbatim; any edit yields `LICENSE_SIGNATURE_INVALID`. See [`architecture`](./docs/enUS/architecture.md). |
| Fail-closed error reporting | The verifier returns a stable `LICENSE_*` code on every supported entry point instead of panicking on malformed input (continuously fuzz/race verified in CI). |
| Golden envelope vectors carry no private key | Test vectors embed only public keys, canonical payloads, and signatures. See [`architecture`](./docs/enUS/architecture.md#envelope-format). |

### Components

| Package / Command      | Role                                                                 |
| ---------------------- | -------------------------------------------------------------------- |
| `pkg/license`          | **Client-side** verification only. Public keys, signature checking, validation orchestration, fail-closed. **Never contains private keys.** |
| `pkg/fingerprint`      | Cross-platform device fingerprint (Linux/macOS/Windows + fallback).  |
| `internal/issuer`      | **Issuer-side** private-key logic (keygen, signing, issuing, revocation lists). Isolated via Go `internal/`. |
| `cmd/license-tool`     | Issuer CLI: `keygen`, `public-key`, `lint`, `request`, `issue`, `batch`, `renew`, `diff`, `verify`, `inspect`, `fingerprint`, `revoke-list`, `algorithms`, `migrate`, `migrate-check`, `version`. |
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
        case license.CodeClockRollback:
            // warn about the system clock; block time-bound features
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

- **Issuer side** (`internal/issuer` + `cmd/license-tool`): holds the private
  key, runs `keygen`/`issue`/`revoke-list`/`migrate`. Runs only on trusted issuer
  machines. The private key is written mode `0600` and never overwritten without
  `-force`.
- **Client side** (`pkg/license`): embeds public keys only, verifies and gates.
  Cannot import `internal/issuer` (enforced by Go's `internal/` mechanism), so
  private-key logic never links into a client binary.

### What business questions it answers

| Business need | Mechanism | On failure |
| ------------- | --------- | ---------- |
| "Is this license genuine and unmodified?" | Signature over the canonical payload and protocol-specific domain | `LICENSE_SIGNATURE_INVALID` / `LICENSE_MALFORMED` |
| "Has this customer's subscription expired?" | `license_type` time semantics + `expires_at` + grace period | `LICENSE_EXPIRED` / status `grace` |
| "Is this edition/feature allowed?" | Edition defaults unioned with `features`; `RequireFeature` | `LICENSE_FEATURE_UNAVAILABLE` |
| "Are they within seat/usage limits?" | Range-validated `limits`; `CheckLimit` | `LICENSE_LIMIT_EXCEEDED` |
| "Is this running on a licensed device?" | Device binding (`none`/`single`/`multi`) + fingerprint | `LICENSE_DEVICE_MISMATCH` |
| "Is this build within the covered version range?" | `version_constraint` with maintenance/covered ceiling (fail-closed) | `LICENSE_VERSION_UNSUPPORTED` |
| "Has this specific license been revoked?" | Signed offline revocation list | `LICENSE_REVOKED` |
| "Did someone roll the clock back to dodge expiry?" | Integrity-protected local rollback state (naive rollback only) | `LICENSE_CLOCK_ROLLBACK` |

### Security model (summary)

- **ML-DSA-65 signing by default.** Ed25519 v2 requires an explicit compatibility policy. PKCS#1v1.5, MD5, SHA-1, ECB and home-grown crypto are forbidden.
- Signature covers the **complete canonical payload** (deterministic sorted-key JSON): it provides **origin authentication and integrity, not confidentiality** — payloads are readable.
- Constant-time comparison (`subtle.ConstantTimeCompare`) for sensitive comparisons.
- Private key **never** appears in client code, binaries, git, logs, or test fixtures; the CLI uses `internal/issuer` and `internal/suite` to sign.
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

- **Coverage:** `go test ./cmd/... ./internal/... ./pkg/... -covermode=atomic` reports the total statement
  coverage published from a single machine-readable source of truth
  ([`.github/go-test-report.json`](./.github/go-test-report.json)); the CI gate
  requires at least 93% overall and 88% per package. The exact percentage and per-package
  breakdown are generated into [`docs/enUS/quality.md`](./docs/enUS/quality.md)
  by `ci-recipes grantseal generate-quality-docs` (do not hand-edit), and the Coverage
  badge above is generated by CI from the same run.
- **Performance.** For Ed25519 v2 in seven paired runs on Apple M5 with Go 1.27.4,
  `BenchmarkValidateMemory` went from 306 to 234 allocations and from 23,634
  to 17,953 bytes per operation (medians). See the
  [performance report](./docs/enUS/performance.md) for commands and timings.

Verification has distinct cost/side-effect profiles depending on the path:

1. **In-memory authenticity checks** — `Verifier.VerifyDocument` checks the signature and the supplied suite policy. The low-level `Verifier.Verify` accepts only v2 envelopes. Neither grants access.
2. **Full policy validation** — signature verify plus enum/time/device/version
   policy checks against in-memory input.
3. **File load + rollback state persistence** — `Manager.LoadAndValidate` reads
   the license file and may read/write the anti-rollback state file (disk I/O).
4. **Device fingerprint collection** — `pkg/fingerprint` reads platform hardware
   identifiers; cost and availability depend on the host OS.

### Install

`license-tool` is the **issuer-side** CLI (it holds private-key logic and is only
for authorized issuers). Build the v2 candidate from this checkout with
`go build -o ./license-tool ./cmd/license-tool`. The following distribution
channels install published versions. Check `license-tool version` before choosing defaults.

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

The release workflow verifies the archives and images, signs the artifacts
and publishes build provenance. Tag-driven runs promote a draft after
verification. For a release created in the GitHub UI, wait for the
[Release workflow](https://github.com/soulteary/grantseal/actions/workflows/release.yml)
to succeed before downloading assets. Check the signatures and checksums below.

```bash
# 0. Download the release assets you want to verify (archive, checksums,
#    the cosign signature/certificate for each, and the SBOM) from the
#    releases page: https://github.com/soulteary/grantseal/releases

# 1. Verify checksums.txt was signed by this repo's GitHub Actions (keyless).
cosign verify-blob \
  --certificate checksums.txt.pem \
  --signature   checksums.txt.sig \
  --certificate-identity-regexp '^https://github.com/soulteary/grantseal/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  checksums.txt

# 2. Verify your archive's SHA-256 is listed in the (now-trusted) checksums.txt.
sha256sum -c --ignore-missing checksums.txt

# (Alternatively verify the archive's own cosign signature directly.)
cosign verify-blob \
  --certificate grantseal_<version>_<os>_<arch>.tar.gz.pem \
  --signature   grantseal_<version>_<os>_<arch>.tar.gz.sig \
  --certificate-identity-regexp '^https://github.com/soulteary/grantseal/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  grantseal_<version>_<os>_<arch>.tar.gz

# 3. Verify the container image signature (keyless).
cosign verify \
  --certificate-identity-regexp '^https://github.com/soulteary/grantseal/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  soulteary/grantseal:<version>

# 4. Verify build provenance (SLSA attestation) for the archive and image.
gh attestation verify grantseal_<version>_<os>_<arch>.tar.gz --repo soulteary/grantseal
gh attestation verify oci://soulteary/grantseal:<version> --repo soulteary/grantseal

# 5. Inspect the CycloneDX SBOM published alongside the release.
#    grantseal_<version>_<os>_<arch>.tar.gz.sbom.cdx.json  (download from the release)
jq '.metadata.component.name, (.components // [] | length)' \
  grantseal_<version>_<os>_<arch>.tar.gz.sbom.cdx.json
```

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

### 证据而非口号

| 主张 | 你如何验证 |
| ---- | ---------- |
| 零第三方依赖 | `go.mod` 无外部模块 `require`；用 `go build ./...` 构建即可确认。 |
| 显式算法策略 | `pkg/license/signature_policy.go` 限制允许的算法。混合签名必须同时通过两项验证。 |
| 私钥绝不链接进客户端 | 客户端只 import `pkg/license`；签发逻辑由 `internal/issuer` 和 `internal/suite` 实现。CI 扫描最终发布归档中的密钥材料并强制归档白名单。 |
| 签名覆盖整个 payload | 确定性规范化 JSON 被逐字签名；任何改动都会得到 `LICENSE_SIGNATURE_INVALID`。见[架构文档](./docs/zhCN/architecture.md)。 |
| fail-closed 错误上报 | 每个受支持入口对非法输入返回稳定的 `LICENSE_*` 错误码而非 panic（CI 持续以 fuzz/race 验证）。 |
| golden 信封向量不含私钥 | 测试向量仅嵌入公钥、规范化 payload 与签名。见[架构文档](./docs/zhCN/architecture.md#信封格式)。 |

### 组件

| 包 / 命令 | 职责 |
| --------- | ---- |
| `pkg/license` | **客户端**验证（公钥、签名校验、校验编排、fail-closed），**绝不含私钥**。 |
| `pkg/fingerprint` | 跨平台设备指纹（Linux/macOS/Windows + 回退）。 |
| `internal/issuer` | **签发端**私钥逻辑（keygen、签名、签发、撤销列表），通过 Go `internal/` 隔离。 |
| `cmd/license-tool` | 签发端 CLI：`keygen`、`public-key`、`lint`、`request`、`issue`、`batch`、`renew`、`diff`、`verify`、`inspect`、`fingerprint`、`revoke-list`、`algorithms`、`migrate`、`migrate-check`、`version`。 |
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
        case license.CodeClockRollback:
            // 提示系统时钟异常，禁用与时间相关的功能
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

- **签发端**（`internal/issuer` + `cmd/license-tool`）：持有私钥，运行
  `keygen`/`issue`/`revoke-list`/`migrate`，仅在受信任的签发机器上运行。私钥以 `0600` 权限
  写入，且不加 `-force` 不会覆盖。
- **客户端**（`pkg/license`）：只内置公钥，负责验证与门禁。借助 Go 的 `internal/`
  机制，客户端无法 import `internal/issuer`，私钥逻辑绝不链接进客户端二进制。

### 它能回答哪些业务问题

| 业务需求 | 机制 | 失败时 |
| -------- | ---- | ------ |
| “这份授权是否真实、未被修改？” | 对协议专用签名域及规范化载荷验签 | `LICENSE_SIGNATURE_INVALID` / `LICENSE_MALFORMED` |
| “该客户的订阅是否已到期？” | `license_type` 时间语义 + `expires_at` + 宽限期 | `LICENSE_EXPIRED` / 状态 `grace` |
| “这个版本/功能是否被允许？” | edition 默认功能与 `features` 取并集；`RequireFeature` | `LICENSE_FEATURE_UNAVAILABLE` |
| “是否在席位/用量额度内？” | 带范围校验的 `limits`；`CheckLimit` | `LICENSE_LIMIT_EXCEEDED` |
| “是否运行在被授权的设备上？” | 设备绑定（`none`/`single`/`multi`）+ 指纹 | `LICENSE_DEVICE_MISMATCH` |
| “这个构建是否在覆盖的版本范围内？” | 带维护/覆盖上限的 `version_constraint`（fail-closed） | `LICENSE_VERSION_UNSUPPORTED` |
| “这份具体授权是否已被撤销？” | 签名的离线撤销列表 | `LICENSE_REVOKED` |
| “有人把时钟回拨以规避到期吗？” | 完整性保护的本地回拨状态（仅朴素回拨） | `LICENSE_CLOCK_ROLLBACK` |

### 安全模型（摘要）

- **默认使用 ML-DSA-65 签发**。接受 Ed25519 v2 需显式启用兼容策略。禁止 PKCS#1v1.5、MD5、SHA-1、ECB 及自制算法。
- 签名覆盖**完整规范化 payload**（键排序的确定性 JSON）：提供**来源认证与完整性，
  而非保密性**——payload 可被读取。
- 敏感比较使用常量时间比较（`subtle.ConstantTimeCompare`）。
- 私钥**绝不**出现在客户端代码、二进制、git、日志或测试固定数据中；CLI 通过
  `internal/issuer` 与 `internal/suite` 完成签发。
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

- **覆盖率：** `go test ./cmd/... ./internal/... ./pkg/... -covermode=atomic` 的总语句覆盖率来自唯一机器可读事实来源
  （[`.github/go-test-report.json`](./.github/go-test-report.json)），CI 要求总覆盖率至少 93%，
  各包至少 88%。具体百分比与分包细节由 `ci-recipes grantseal generate-quality-docs`
  生成到 [`docs/zhCN/quality.md`](./docs/zhCN/quality.md)（请勿手工编辑），顶部
  Coverage 徽章由 CI 基于同一次运行生成。
- **性能。** 使用 Ed25519 v2 在 Apple M5、Go 1.27.4 上交替运行七轮，完整内存校验每次分配对象数的中位数
  从 306 降至 234，分配字节数从 23,634 降至 17,953。详见[性能报告](./docs/zhCN/performance.md)。

验证在不同路径上有各异的开销与副作用：

1. **内存验签** —— `Verifier.VerifyDocument` 校验签名及指定的算法策略，底层 `Verifier.Verify` 只处理 v2 信封。二者均不授予访问权限。
2. **完整策略校验** —— 验签之外再对内存输入做枚举/时间/设备/版本策略校验。
3. **文件读取 + 回拨状态落盘** —— `Manager.LoadAndValidate` 读取许可文件，并可能
   读写防回拨状态文件（涉及磁盘 I/O）。
4. **设备指纹采集** —— `pkg/fingerprint` 读取平台硬件标识；开销与可用性取决于宿主
   操作系统。

### 安装

`license-tool` 是**签发端** CLI，包含私钥操作。构建 v2 候选版本请在本分支运行
`go build -o ./license-tool ./cmd/license-tool`。以下渠道提供已发布版本，使用前请运行
`license-tool version` 确认版本对应的默认策略。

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

发布流程会校验归档和镜像，对产物签名并生成构建证明。推送标签时，流程在校验通过后
发布草稿。从 GitHub 网页创建版本时，请等待 [Release 工作流](https://github.com/soulteary/grantseal/actions/workflows/release.yml)
成功后再下载产物，按下列步骤验证签名和校验和。

```bash
# 0. 从发布页下载要校验的产物（归档、checksums、各自的 cosign 签名/证书、SBOM）：
#    https://github.com/soulteary/grantseal/releases

# 1. 校验 checksums.txt 由本仓库的 GitHub Actions 无密钥（keyless）签名。
cosign verify-blob \
  --certificate checksums.txt.pem \
  --signature   checksums.txt.sig \
  --certificate-identity-regexp '^https://github.com/soulteary/grantseal/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  checksums.txt

# 2. 校验归档的 SHA-256 出现在（已可信的）checksums.txt 中。
sha256sum -c --ignore-missing checksums.txt

# 3. 校验容器镜像签名（keyless）。
cosign verify \
  --certificate-identity-regexp '^https://github.com/soulteary/grantseal/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  soulteary/grantseal:<version>

# 4. 校验归档与镜像的构建 provenance（SLSA 证明）。
gh attestation verify grantseal_<version>_<os>_<arch>.tar.gz --repo soulteary/grantseal
gh attestation verify oci://soulteary/grantseal:<version> --repo soulteary/grantseal

# 5. 查看随发布一同发布的 CycloneDX SBOM。
jq '.metadata.component.name, (.components // [] | length)' \
  grantseal_<version>_<os>_<arch>.tar.gz.sbom.cdx.json
```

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
