# Security Policy

Related: [Code of Conduct](CODE_OF_CONDUCT.md) | [Contributing Guide](CONTRIBUTING.md) | [Architecture](docs/enUS/architecture.md) · [架构](docs/zhCN/architecture.md) | [Docs: English](docs/enUS/README.md) · [中文文档](docs/zhCN/README.md)

## Goals

grantseal is an **offline** licensing system. Its goal is to **raise the cost of
forgery and offline tampering**, not to make software uncrackable. It provides:

- **Origin authentication and integrity** for licenses and revocation lists via
  ML-DSA or hybrid v3 signatures over domain-separated canonical payloads.
  Ed25519 v2 requires explicit compatibility.
- Fail-closed authorization. Handle every error, including errors outside the
  [SDK code registry](pkg/license/errors.go).
- Client verification using trusted public keys. The issuer keeps signing keys
  in a separate, controlled environment.

It explicitly does **not** provide confidentiality of the license contents
(payloads are readable), protection against a modified client binary, or
protection against a privileged (root/admin) local adversary.

## Trust boundaries

| Boundary | Trusted side | Untrusted side | Enforced by |
| -------- | ------------ | -------------- | ----------- |
| Signing keys | Trusted issuer system | Clients, logs and distributed artifacts | Clients use public keys. External applications cannot directly import `internal/issuer`. CI checks the archive allowlist. |
| Signature verification | Embedded public key(s) in the client `KeyRing` | The license file, revocation list, and their transport | `pkg/license` verifies the selected suite over domain-separated canonical bytes |
| Optional clock rollback state | Application-supplied HMAC key | Local state file | HMAC-SHA256 detects edits. A valid older snapshot can still be restored. See [clock limits](#clock--rollback-limits). |
| Time source | `SystemClock` by default or a caller-supplied `TrustedTimeProvider` | Environment controlled by a local administrator | Check clock availability and optionally persist a high-water mark |
| Device identity | Hashed fingerprint categories | Raw hardware identifiers | `pkg/fingerprint` never exports or logs raw values |

The verifier processes **untrusted input**. No untrusted data is allowed to
mutate trusted state before its signature has been proven authentic — in
particular the anti-rollback state is loaded, checked, and saved **only after**
the signature verifies (see [architecture](docs/enUS/architecture.md#verification-order)).

## Threat model

| Threat | Protection | Residual risk / limits |
| ------ | ---------- | ---------------------- |
| **Forgery** — mint a license that verifies | The client checks signatures against trusted keys and configured policy | Depends on the private key staying secret and the public key reaching the client through a trusted channel |
| **Tampering** — edit edition, expiry, limits or device list | The signature authenticates the complete canonical claims. Parsing, key and policy checks can also reject the file. | The signature does not protect unrelated transport metadata. |
| **Algorithm / schema downgrade** | V2 accepts only Ed25519. V3 binds suite, purpose, key ID and protocol to the signed payload. No fallback | A compatibility policy still accepts approved old keys until retired |
| **Key substitution / splicing** | The payload `key_id` must equal the envelope `key_id`; unknown/disabled/out-of-window keys are rejected | Relies on correct key-ring configuration by the client |
| **Clock rollback** | With `WithRollbackStore`, a backward jump beyond tolerance returns `LICENSE_CLOCK_ROLLBACK` on an otherwise valid trial or subscription | A privileged user can delete or restore state and manipulate time |
| **Resource exhaustion** | Independent size caps (`MaxLicenseFileSize`, `MaxRevocationFileSize`, `MaxRollbackStateSize`), a revoked-ID cap (`MaxRevokedIDs`), payload entry/length caps, and `DisallowUnknownFields` with trailing-data rejection | Bounds work; does not bound attacker retries |
| **Product version limits** | Any constraint requires a running version. Active comparisons reject unparseable versions and enforce inclusive bounds. | Supply a trusted `ProductVersion`. A maintenance date needs `covered_max_version` or a legacy `min_version` baseline to limit later builds. |
| **Offline revocation** | Configure a required signed list, keep its sequence floor current and update the list before expiry | No list is required by default. A disconnected client cannot learn about newer revocations. |
| **Binary patching / reverse engineering** | — | **Out of scope.** A determined attacker can patch the client to skip verification; combine with obfuscation / server-side checks for high-value assets |

## Cryptography and implementation requirements

- **Protocol v2 accepts only Ed25519.** Protocol v3 permits the registered ML-DSA suites
  and the RFC 10073 ML-DSA-65 + Ed25519 composite. Both components must verify.
  Never reuse component keys or retry a weaker scheme. PKCS#1v1.5, MD5,
  SHA-1, ECB and custom signature designs remain prohibited.
- **Signatures provide origin authentication and integrity, not
  confidentiality.** The canonical payload is Base64URL-encoded, not encrypted;
  anyone can read a license's contents. Do not put secrets in a payload.
- Sensitive comparisons use `crypto/subtle.ConstantTimeCompare`.
- **Key bytes use padded Base64URL.** V3 also requires a suite and key-type prefix. `AddPublicKeyBase64` and
  `DecodePrivateKey` reject standard-alphabet Base64 (with `+`/`/`) so there is a
  single unambiguous encoding for keys.
- `limits` are range-validated; negative/overflowing values are rejected.
- License files use **atomic writes** (temp file + `rename`) and default to
  **not overwriting** existing files.
- Grant access only after successful validation and the required feature and
  quota checks. CI exercises malformed inputs with fuzz tests and runs race checks.
- Exclude signing keys, hardware identifiers and full license bodies from logs.
  `inspect` intentionally prints claims. Treat its output as sensitive.

## Private-key isolation (verifiable architecture)

- External applications use `pkg/license`. Go restricts direct imports of
  `internal/issuer` and `internal/suite` to the Grantseal tree. The SDK uses
  shared suite code for verification. No signing key is required by the verifier.
- `license-tool` includes both signing and public-key verification commands.
  `keygen` requests mode `0600` for private keys on Unix. Restrict Windows ACLs.
  Replacement requires `-force`. The two files are not replaced as a single
  transaction. After an interrupted or failed rotation, compare the public key
  derived by `public-key` with the expected key before distribution.
- The [v2 test vectors](pkg/license/testdata/vectors/v2/README.md) publish a
  throwaway Ed25519 seed for reproduction. Never trust these keys in production.
- The [release workflow](.github/workflows/release.yml) checks the source tree,
  enforces an archive allowlist on the pre-publication build and compares archive
  hashes after upload. These checks cannot detect every possible embedded secret.

## Post-quantum transition

The v2.0.0 candidate signs with ML-DSA-65 by default. The default verifier
requires a post-quantum signature and rejects Ed25519 v2 even if the old key
is loaded. Hybrid verification requires both components of one composite.
See [release readiness](docs/enUS/v2-readiness.md) for the status of independent
review and local tests. Cross-implementation tests alone do not establish
security or suitability for a specific device.

Trust settings come from the application
or an authenticated update, never from a license. Separately protect the
software updater, key distribution, migration approval ledger and clock.
The CLI has no way to establish ledger origin or freshness by itself.

A signed historical file alone cannot authorize reissuance. Reconcile current
entitlements and revocation data independently. Verify the resulting document
under the target policy. Periodically refresh revocations. Verify the source
of custom revocation providers, which the application implicitly trusts.
No suite can protect a modified verifier or teach a disconnected device that
a key has been compromised. Grantseal claims no certification.

See [post-quantum signatures](docs/enUS/post-quantum.md),
[key management](docs/enUS/key-management.md) and [migration](docs/enUS/migration.md).

[Offline policy](docs/enUS/offline-policy.md) is trusted external configuration. Protect
its origin, clock, sequence floor and updates independently. A required list
expires even for perpetual licenses. Replace it before the deadline. Storing
a fixed minimum alone cannot detect a replay above that minimum. To remember
later lists, initialize a local CLI checkpoint once, then pass `-revocation-state`
on every verification. Preserve its signed list and permanent lock file. A signature
does not prevent restoring a previously valid disk image. Protect the directory,
updates and sequence floor accordingly. The CLI lock coordinates cooperating local
commands only. Go file stores still require a single writer process. Treat
`migrate-check` output as unsigned diagnostic information and always authorize
with fresh validation.

## Key lifecycle

- **Generate** keys with `license-tool keygen` on a trusted issuer machine.
- **Store** signing keys in controlled storage. The CLI reads key files.
  Using a non-exportable HSM key requires a separate integration. Keep production
  keys out of source control, logs, client builds and container images.
- **Rotate** by issuing new licenses under a new `key_id` while keeping old
  public keys in the client `KeyRing`, so previously issued licenses keep
  validating.
- **Disable / revoke a key** in the ring to reject licenses signed by it
  (`LICENSE_KEY_DISABLED` / `LICENSE_KEY_REVOKED`).

## Offline revocation freshness

Individual licenses are revoked with a **signed** revocation list
(`license-tool revoke-list`), verified client-side against a trusted key ring. In
an offline deployment the client only enforces the revocation list it currently
holds; it cannot learn about newer revocations without a fresh, signed list. To
tighten freshness, distribute updated revocation lists over a signed OTA channel
and/or add online revocation checks for high-value assets.

Ed25519 list key windows use verification time. V3 list key windows use signed
issuance time. For current schema 2 lists, both paths apply the following checks.

1. **Signature authenticity** — verify the suite against the trusted list key and the
   revocation signing domain. Check canonical bytes before installing the list.
2. **Structure and list policy** — require a supported schema, non-empty
   `list_id`, positive `sequence`, nonzero `issued_at` and a later `expires_at`.
   Unsupported schemas can return `LICENSE_UNSUPPORTED_SCHEMA`. Invalid schema 2
   list structure returns `LICENSE_MALFORMED`. Enforce any configured ID and floor.
3. **Freshness at load** — ordinary loading allows clock skew. With a pinned
   list, the validity interval is `issued_at <= now < expires_at` without skew.
   A positive `MaxAge` adds an age limit. `WithoutFreshness` skips these load-time
   comparisons for archival use. Keep archival state separate from live replay state.
4. **Replay state** — a configured `StateStore` rejects a lower sequence
   (`LICENSE_REVOCATION_STALE`) or the same sequence with a different payload
   digest (`LICENSE_REVOCATION_ROLLBACK`), including during archival loading.
   The [SDK file store](#revocation-state-store-concurrency--deployment) needs
   a single writer process.

At validation time, `Manager` checks the signature policy of an SDK-loaded signed
list. With `WithRequiredRevocation`, it also requires a verified schema 2 list,
its configured ID and minimum sequence, and the exact validity interval on
every use, including lifetime licenses and lists loaded with `WithoutFreshness`.
Reload lists after key or policy changes. A custom provider is trusted by the
application and cannot satisfy the required-list option.

## Revocation state store: concurrency & deployment

The anti-replay high-water mark (layer 4 above) is persisted through a
`RevocationStateStore`. The bundled `FileRevocationStateStore` authenticates a
single JSON file with HMAC-SHA256 and serializes the
read→classify→write transaction across in-process instances via a package-level
per-path lock. It takes **no OS-level file lock** (a deliberate zero-dependency,
no-platform-syscall design limit), so its concurrency guarantees hold **only
within a single process**. Two OS processes writing the same state file can lose
an update:

```mermaid
sequenceDiagram
    participant A as Process A
    participant F as state file
    participant B as Process B
    A->>F: read seq=10
    B->>F: read seq=10
    A->>F: write seq=11
    B->>F: write seq=12
    Note over F: the per-path mutex is in-process only; with no cross-process lock, B's write is a lost update
```

Choose one of three safe deployment shapes:

1. **Single writer process (file store).** Exactly one process owns the state
   file and performs every `CheckAndSaveRevocationState`. This is the simplest
   shape and the intended use of `FileRevocationStateStore` for offline,
   single-process deployments. The optional
   `NewFileRevocationStateStoreExclusive` constructor fails closed
   (`LICENSE_REVOCATION_STATE_INTEGRITY_FAILURE`) if a second exclusive store is
   built for the same path within the *same* process before the first is
   `Close`d — a guardrail against accidental in-process duplicate writers. It
   does **not** detect a second OS process.
2. **Custom atomic backend (multi-process / multi-instance).** For more than one
   writer, implement `RevocationStateStore` over a store with atomic
   compare-and-set — SQLite (`UPDATE ... WHERE sequence < ?`), Redis
   (`WATCH`/`MULTI` or a Lua script), or an RDBMS (`SELECT ... FOR UPDATE`) — and
   make `CheckAndSaveRevocationState` serializable **across processes** while
   preserving the exact stale/rollback/idempotent classification. grantseal
   itself stays zero-dependency and ships no such driver.
3. **Read-only replicas + a single writer.** Many processes may read the state,
   but only one performs writes; readers must not call
   `CheckAndSaveRevocationState`/`SaveRevocationState` against the shared file.

This is an in-process guardrail only — cross-process single-writer discipline
must still come from the deployment (shape 1 or 3) or a cross-process backend
(shape 2).

## Fingerprint privacy & drift

- `ComputeDefault` uses fingerprint v2, selecting a primary identifier by
  platform priority. `Compute` retains the v1 scheme that combines the collected
  components. Recompute the original scheme for existing bindings.
- The fingerprint is scoped by product namespace and hashed with SHA-256
  or HMAC-SHA256. Treat it as a linkable device identifier. It does not
  authenticate the device. Fingerprint results omit raw hardware values.
- **Drift** is expected in VMs, containers, or after hardware changes /
  reinstalls; the fingerprint may change and cause `LICENSE_DEVICE_MISMATCH`.
  Provide a re-binding / support path (show the request code from
  `GetDeviceRequestCode`).

## Clock & rollback limits

- `Manager` uses the system clock by default. Use `WithClock` for a trusted
  time source. Failure to obtain trusted time during validation returns
  `LICENSE_CLOCK_ROLLBACK`.
- To detect backward jumps across validations, configure `WithRollbackStore`
  with a store from `NewRollbackStore`. Share the same store instance across
  concurrent validations. Its mutex only coordinates that instance. A jump
  beyond the configured tolerance returns `LICENSE_CLOCK_ROLLBACK`.
- If the state file is corrupt, the policy is **fail-closed by
  `license_type`**: `trial`/`subscription` are rejected
  (`LICENSE_STATE_INTEGRITY_FAILURE`) and the corrupt state is **never silently
  reset** to bypass detection. A time-independent `lifetime` license does **not**
  participate in anti-rollback at all — the state file is neither read, written,
  nor reset for it — so a corrupt state cannot deny a lifetime license (by
  design; do not rely on this path to detect clock tampering for lifetime
  licenses).
- Supply a protected HMAC key. `DeriveRollbackKeyStrict` can bind a secret to
  a non-empty device fingerprint. The caller is responsible for secret quality.
  A secret embedded in a client binary can be recovered by a privileged user.
- HMAC detects edits while the key remains protected. It cannot detect deletion
  or restoration of an entire previously valid snapshot. Protect the state
  directory and use an independent trusted reference where rollback matters.

## `inspect` is diagnostics, not authorization

`license-tool inspect` verifies the signature under the selected signature
policy, including configured algorithm retirement, and prints the claims.
It skips entitlement checks such as activation, expiry, device binding,
product, version and revocation. Authorize with `verify` or
`Manager.LoadAndValidate` and apply the application's feature and limit checks.

## Deployment checklist

- [ ] Production signing keys stay on trusted issuer systems. Check permissions
      and confirm each key pair before distributing public keys.
- [ ] During rotation retain only the public keys and algorithms still authorized
      for the deployment. Remove or revoke compromised keys.
- [ ] Public keys reach clients over a trusted channel (shipped with the signed
      binary, or a signed OTA update).
- [ ] Callers pass `ProductID` and `ProductVersion` whenever a product/version
      constraint may be present (version checks are fail-closed).
- [ ] If clock rollback detection is required, configure and protect the store
      and its HMAC key. For mandatory revocation, pin the list ID and sequence
      floor and track later accepted sequences independently.
- [ ] The client branches on `license.CodeOf(err)` and offers recovery paths
      (renew, re-bind, re-import); it does not ignore verification errors.
- [ ] For high-value assets, pair offline verification with obfuscation and/or
      server-side checks and a signed OTA channel for revocation freshness.
- [ ] Gate on `verify` / `LoadAndValidate`, never on `inspect`.

## Reporting a vulnerability

Please report security issues privately to the maintainers of
`github.com/soulteary/grantseal` rather than opening a public issue.
