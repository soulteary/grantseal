# grantseal

![Grantseal v2.0.0 — Offline software licensing with post-quantum signatures for Go](.github/grantseal-banner.jpg)

[![CI](https://github.com/soulteary/grantseal/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/soulteary/grantseal/actions/workflows/ci.yml) [![Release](https://github.com/soulteary/grantseal/actions/workflows/release.yml/badge.svg)](https://github.com/soulteary/grantseal/actions/workflows/release.yml) [![Go Report Card](./.github/goreportcard.svg)](./.github/goreportcard-report.md) [![Coverage](./.github/coverage.svg)](./.github/go-test-report.md) [![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE) [![Go Version](https://img.shields.io/badge/go-1.27.5-00ADD8.svg)](https://go.dev/)

**English** | [简体中文](./README.zh-CN.md) · [Quick start](#quick-start) · [Architecture](#architecture) · [Documentation](./docs/enUS/README.md) · [Changelog](./CHANGELOG.md)

`grantseal` is a Go 1.27.5 library and CLI for **offline software licensing**.
It uses the Go standard library without third-party dependencies. The issuer
signs licenses and revocation lists. The application verifies them locally
using trusted public keys.

**Grantseal v2.0.0** signs new licenses and revocation lists with
[ML-DSA-65](./docs/enUS/post-quantum.md) in [protocol v3](./docs/enUS/protocol-v3.md) by default.
The default policy, `require-post-quantum`, accepts ML-DSA-44, ML-DSA-65,
ML-DSA-87 and the hybrid suite. Both hybrid components must verify.
See the [v2.0.0 release notes](./docs/enUS/release-notes-v2.0.0.md) and [upgrade and verification guide](./docs/enUS/v2-readiness.md).

**Upgrading from v1.5.0** · The v1 defaults are Ed25519 and protocol v2.
Upgrade verifiers and [distribute trusted keys](./docs/enUS/key-management.md)
before issuing v3 files. Use `-policy legacy-only` for a v2-only client or
`-policy legacy-compatible` for a controlled overlap. See the
[compatibility matrix](./docs/enUS/compatibility.md),
[offline policy](./docs/enUS/offline-policy.md) and [migration guide](./docs/enUS/migration.md).

Its goal is to **raise the cost of forgery and offline tampering**, not to make
software uncrackable. See [`SECURITY.md`](./SECURITY.md) for the honest threat
model and limits.

## Architecture

![Grantseal signs licenses on the issuer system. Clients verify the signed files offline and apply feature and usage limits.](./.github/grantseal-architecture-en.gif)

Keep private keys on the issuer. Deliver public keys and verification policies
through a trusted channel, separately from license files and revocation lists.
See [trust boundaries and verification order](./docs/enUS/architecture.md).

## Is grantseal for you?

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

## Verification checks

| Claim | How you can verify it |
| ----- | --------------------- |
| Zero third-party dependencies | `go.mod` has no `require` block for external modules; build with `go build ./...`. |
| Explicit algorithm policy | `pkg/license/signature_policy.go` restricts acceptable suites. Hybrid verification requires both signatures. |
| Public-key verification | `pkg/license` accepts verification keys. The release workflow checks archive contents against an allowlist. Keep production signing keys on trusted issuer systems. |
| Signed claims | Both protocols authenticate canonical claims with a purpose-specific domain. A malformed file or disallowed suite can be rejected before signature verification. See [architecture](./docs/enUS/architecture.md). |
| Error handling | Check the error before granting access. Use `license.CodeOf(err)` for recognized SDK errors and deny access on unknown failures. |
| Reproducible test vectors | The [v2 fixtures](./pkg/license/testdata/vectors/v2/README.md) include a public test seed. Never use the fixture keys in production. |

## Components

| Package / Command      | Role                                                                 |
| ---------------------- | -------------------------------------------------------------------- |
| `pkg/license` | Client SDK for public-key verification, entitlement checks and optional revocation and clock rollback checks. |
| `pkg/fingerprint`      | Cross-platform device fingerprint (Linux/macOS/Windows + fallback).  |
| `internal/issuer`      | **Issuer-side** private-key logic (keygen, signing, issuing, revocation lists). Isolated via Go `internal/`. |
| `cmd/license-tool`     | Issuance and verification CLI: `keygen`, `public-key`, `lint`, `request`, `issue`, `batch`, `renew`, `diff`, `verify`, `inspect`, `fingerprint`, `revoke-list`, `algorithms`, `migrate`, `migrate-check`, `version`. |
| `cmd/grantseal-bench` | Local benchmark tool built from source. See [performance](./docs/enUS/performance.md). |
| `examples/`            | Client integration & batch-issue config examples. See [`examples/README.md`](./examples/README.md). |

## Quick start

Run these commands in a clean Grantseal v2.0.0 checkout. The demo subscription starts at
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

## Offline delivery

Run `go run ./cmd/license-tool lint -json -config examples/issue-config.json`
to check an order without a private key. See the [delivery guide](./docs/enUS/delivery.md)
for device requests, batch issuance, renewal, comparisons and edition overrides.
These commands are available in v1.3.0 and later.

## Minimal client integration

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

## Issuer vs. client boundary

- Run `keygen`, `issue`, `batch`, `renew`, `revoke-list` and `migrate` on a trusted issuer system. `keygen` requests mode `0600` for private keys on Unix and requires `-force` to replace existing keys. Restrict access with ACLs on Windows.
- Deploy only trusted public keys and policy to clients. External applications use `pkg/license`. The CLI can run `verify`, `inspect` and `migrate-check` without a signing key. Only `verify` evaluates a license for access.
- The example above uses the default signature policy. To require a signed list or persist clock rollback state, configure a `Manager` with [`WithRequiredRevocation`](./docs/enUS/offline-policy.md) or [`WithRollbackStore`](./SECURITY.md#clock--rollback-limits), respectively.

## What business questions it answers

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

## Security model (summary)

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

## Testing, coverage & performance

CI runs tests on Linux, macOS and Windows, with race detection on Linux.
The v3 tests exercise license and revocation policies for each suite. On macOS,
[the interoperability check](./pkg/license/testdata/v3/verify.py) uses Python
and OpenSSL to verify fixed vectors and fresh CLI output. The Go CLI also
verifies v3 files signed by OpenSSL. The Go client and issuer need neither
test tool at runtime.

- **Coverage** — For `cmd`, `internal` and `pkg`, CI requires 93% overall and 88% per package. PRs also require 90% coverage on changed code. The [coverage report](./docs/enUS/quality.md) derives from the [committed snapshot](./.github/go-test-report.json). See the CI run for the exact commit being evaluated.
- **Performance** — On Apple M5 with Go 1.27.5, the median of five in-memory validation p50s was 113.08 µs for ML-DSA-65 and 44.79 µs for Ed25519. See the [measurements and commands](./docs/enUS/performance.md).

Verification has distinct cost/side-effect profiles depending on the path:

1. **In-memory authenticity checks** — `Verifier.VerifyDocument` checks the signature and the supplied suite policy. The low-level `Verifier.Verify` accepts only v2 envelopes. Neither grants access.
2. **Full policy validation** — signature verify plus enum/time/device/version
   policy checks against in-memory input.
3. **File load + rollback state persistence** — `Manager.LoadAndValidate` reads
   the license file and may read/write the anti-rollback state file (disk I/O).
4. **Device fingerprint collection** — `pkg/fingerprint` reads platform hardware
   identifiers; cost and availability depend on the host OS.

## Install

`license-tool` supports both issuance and public-key verification. Build it from the repository root with
`go build -o ./license-tool ./cmd/license-tool`. The following distribution
channels install published versions. Check `license-tool version` for the installed release. A plain source build reports `dev`. Use `license-tool algorithms -json` to inspect the default algorithm and policy.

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

## Verify a release (supply chain)

Wait for the [Release workflow](https://github.com/soulteary/grantseal/actions/workflows/release.yml) to finish.
[Verify the selected archive and image](./docs/enUS/README.md#verify-a-release)
against the intended tag before installing. The guide uses a published release as an example.

## Documentation

- Full English guide: [`docs/enUS/README.md`](./docs/enUS/README.md)
- Architecture & envelope format: [`docs/enUS/architecture.md`](./docs/enUS/architecture.md)
- Quality & coverage: [`docs/enUS/quality.md`](./docs/enUS/quality.md)
- Performance & benchmarks: [`docs/enUS/performance.md`](./docs/enUS/performance.md)
- Security policy: [`SECURITY.md`](./SECURITY.md)
- Compatibility policy: [`COMPATIBILITY.md`](./COMPATIBILITY.md)
- Examples: [`examples/README.md`](./examples/README.md)

## Roadmap

- Inject a network-backed `TrustedTimeProvider` for authoritative time.
- Fetch signed revocation lists / public-key updates over a signed OTA channel.
- A device re-binding endpoint so users can move licenses between machines.
