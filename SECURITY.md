# Security Policy

Related: [Code of Conduct](CODE_OF_CONDUCT.md) | [Contributing Guide](CONTRIBUTING.md) | [Architecture](docs/enUS/architecture.md) · [架构](docs/zhCN/architecture.md) | [Docs: English](docs/enUS/README.md) · [中文文档](docs/zhCN/README.md)

## Goals

grantseal is an **offline** licensing system. Its goal is to **raise the cost of
forgery and offline tampering**, not to make software uncrackable. It provides:

- **Origin authentication and integrity** for licenses and revocation lists via
  ML-DSA or hybrid v3 signatures over domain-separated canonical payloads.
  Ed25519 v2 requires explicit compatibility.
- A **fail-closed** client verifier that returns stable `LICENSE_*` codes on
  every supported entry point instead of panicking on malformed input
  (continuously exercised by the race detector and fuzz targets in CI).
- Physical separation of private-key logic (`internal/issuer`) from client code
  (`pkg/license`), enforced by Go's `internal/` mechanism.

It explicitly does **not** provide confidentiality of the license contents
(payloads are readable), protection against a modified client binary, or
protection against a privileged (root/admin) local adversary.

## Trust boundaries

| Boundary | Trusted side | Untrusted side | Enforced by |
| -------- | ------------ | -------------- | ----------- |
| Private key material | Issuer machine (`internal/issuer` + CLI) | Everything shipped to customers | Go `internal/` (clients cannot import `internal/issuer`); CI scans the final release archives for key material and enforces an archive allowlist |
| Signature verification | Embedded public key(s) in the client `KeyRing` | The license file, revocation list, and their transport | `pkg/license` verifies the selected suite over domain-separated canonical bytes |
| Anti-rollback state | HMAC key derived from a built-in secret + device fingerprint | The on-disk state file | HMAC-SHA256 tag checked with `subtle.ConstantTimeCompare` — **tamper-evident** against ordinary file edits, **not** secret storage (the built-in secret is recoverable from the binary; see [Clock & rollback limits](#clock--rollback-limits)) |
| Time source | Caller-supplied clock / `TrustedTimeProvider` | The local system clock | Rollback high-water-mark heuristic (naive rollback only) |
| Device identity | Hashed fingerprint categories | Raw hardware identifiers | `pkg/fingerprint` never exports or logs raw values |

The verifier processes **untrusted input**. No untrusted data is allowed to
mutate trusted state before its signature has been proven authentic — in
particular the anti-rollback state is loaded, checked, and saved **only after**
the signature verifies (see [architecture](docs/enUS/architecture.md#verification-order)).

## Threat model

| Threat | Protection | Residual risk / limits |
| ------ | ---------- | ---------------------- |
| **Forgery** — mint a license that verifies | The client checks signatures against trusted keys and configured policy | Depends on the private key staying secret and the public key reaching the client through a trusted channel |
| **Tampering** — edit edition/expiry/limits/device list | Signature covers the **complete canonical payload**; any change yields `LICENSE_SIGNATURE_INVALID` | None for the signed bytes; unsigned transport metadata is not authenticated |
| **Algorithm / schema downgrade** | V2 accepts only Ed25519. V3 binds suite, purpose, key ID and protocol to the signed payload. No fallback | A compatibility policy still accepts approved old keys until retired |
| **Key substitution / splicing** | The payload `key_id` must equal the envelope `key_id`; unknown/disabled/out-of-window keys are rejected | Relies on correct key-ring configuration by the client |
| **Naive clock rollback** — move the clock back to dodge expiry | Integrity-protected local state records a trusted-time high-water mark; large backward jumps report `LICENSE_CLOCK_ROLLBACK` | Detects, does not prevent; a root/admin adversary can delete state or manipulate time beyond the heuristic |
| **Resource exhaustion** | Independent size caps (`MaxLicenseFileSize`, `MaxRevocationFileSize`, `MaxRollbackStateSize`), a revoked-ID cap (`MaxRevokedIDs`), payload entry/length caps, and `DisallowUnknownFields` with trailing-data rejection | Bounds work; does not bound attacker retries |
| **Version-coverage bypass** | Version-constraint checks are **fail-closed**: a constrained license with no/unparseable running version is rejected as `LICENSE_VERSION_UNSUPPORTED` | Callers must pass `ProductVersion` whenever a constraint may be present |
| **Revocation** — keep using a revoked license offline | Licenses and revocation lists are both signed and verified client-side | **Offline freshness limit:** a client only knows about revocations in the list it currently holds; there is no online freshness guarantee (see below) |
| **Binary patching / reverse engineering** | — | **Out of scope.** A determined attacker can patch the client to skip verification; combine with obfuscation / server-side checks for high-value assets |

## Cryptography red lines (enforced in code)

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
- Validation results are **read-only**; the verifier is **fail-closed** and
  returns a stable `LICENSE_*` error on every supported entry point instead of
  panicking on malformed input — a property continuously exercised by the CI
  race detector and fuzz targets rather than asserted as an absolute guarantee.
- Logs are redacted: no private keys, no raw hardware identifiers, no full
  sensitive license bodies.

## Private-key isolation (verifiable architecture)

The isolation is a property you can verify, not a promise:

- Clients import **only** `pkg/license` plus their embedded **public** keys.
  The issuer uses `internal/issuer` and `internal/suite`. External clients
  cannot import these packages. The public verification API accepts no signing secrets.
- `keygen` writes the private key with mode `0600` and refuses to print it or
  overwrite an existing key without `-force`.
- Golden test vectors embed only public keys, canonical payloads, and
  signatures — never a private key (see
  [architecture](docs/enUS/architecture.md#envelope-format)).
- CI scans the **final release archives** for private-key material (PEM
  private-key headers, `*-private.key` names) and enforces an **archive
  allowlist** (`ci-recipes grantseal check-archive-allowlist`) so only the intended files
  ship and a key cannot be included by accident.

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
- **Store** private keys in a secrets manager / HSM in production. Never commit
  them; never bake them into a container image.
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

V2 list key windows use verification time. V3 list key windows use signed
issuance time. Both use schema 2 claims and enforce the following layers.

1. **Signature authenticity** — verify the suite against the trusted list key and the
   revocation signing domain. Check canonical bytes before installing the list.
2. **Static structural invariants** (`validateRevocationV2Static`) — enforced
   **unconditionally**, regardless of freshness: `schema_version == 2`, non-empty
   `list_id`, `sequence > 0`, non-zero `issued_at`, non-nil `expires_at`, and
   `expires_at` strictly after `issued_at`. Violations return `LICENSE_MALFORMED`.
   So `issued_at` being *present and non-zero* is now structurally required for
   every v2 list, even for a deliberate offline replay.
3. **Freshness** (time-relative) — `issued_at` not in the future beyond skew,
   `now` not past `expires_at + skew`, and the optional `MaxAge` bound. This is
   the only layer relaxed by `WithoutFreshness` (used for deliberate offline
   replay of an archived list); it does **not** relax signature authenticity,
   strict/canonical parsing, the static structural invariants, or anti-replay.
4. **Anti-replay** (local high-water mark) — when a `StateStore` is configured,
   a lower sequence is rejected (`LICENSE_REVOCATION_STALE`) and a reused
   sequence with different content is rejected (`LICENSE_REVOCATION_ROLLBACK`);
   this runs even under `WithoutFreshness`. The state store is a
   **single-process writer** — see
   [Revocation state store: concurrency & deployment](#revocation-state-store-concurrency--deployment).

The `issued_at`/`expires_at` fields therefore serve two roles: their *presence
and ordering* is a hard structural requirement (layer 2), while their comparison
against the current clock is the relaxable freshness window (layer 3). There is
still no online freshness guarantee — a client only knows about the list it
holds (Roadmap).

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

- `pkg/fingerprint` derives a fingerprint from stable hardware identifiers by
  **normalizing** them (trim/lowercase/whitespace-collapse), sorting them
  deterministically, scoping by a product namespace, and hashing with SHA-256
  (or HMAC-SHA256 when a key is supplied).
- The hash is a **non-cryptographic identity signal**, not a secret: it provides
  device *identity*, not authentication. Raw hardware values are never exported,
  returned, or logged — only the hash and the category names leave the package.
- **Drift** is expected in VMs, containers, or after hardware changes /
  reinstalls; the fingerprint may change and cause `LICENSE_DEVICE_MISMATCH`.
  Provide a re-binding / support path (show the request code from
  `GetDeviceRequestCode`).

## Clock & rollback limits

- The anti-rollback state remembers the highest trusted time observed and
  detects large backward jumps (`LICENSE_CLOCK_ROLLBACK`). It **detects**, it
  does not **prevent**: a privileged user can delete the state file or otherwise
  manipulate the environment.
- If the state file is corrupt, the policy is **fail-closed by
  `license_type`**: `trial`/`subscription` are rejected
  (`LICENSE_STATE_INTEGRITY_FAILURE`) and the corrupt state is **never silently
  reset** to bypass detection. A time-independent `lifetime` license does **not**
  participate in anti-rollback at all — the state file is neither read, written,
  nor reset for it — so a corrupt state cannot deny a lifetime license (by
  design; do not rely on this path to detect clock tampering for lifetime
  licenses).
- The HMAC key should be derived from a built-in secret **and** a device
  fingerprint (`DeriveRollbackKeyStrict`) so state cannot be transplanted
  between machines.
- **Scope of the HMAC tag — tamper-evident, not tamper-proof.** The built-in
  secret ships inside the client binary, so this mechanism is **tamper-evidence
  against ordinary file modification** (an editor, a script, a copied state
  file), **not** secure local secret storage. It is **not** cryptographically
  impossible to forge: a local high-privilege attacker who reverse-engineers the
  binary can recover the built-in secret, combine it with the device
  fingerprint, and reconstruct the key to mint a valid tag. That adversary is
  **out of scope** (see the binary-patching row above and the Goals section);
  the tag exists to make casual, unprivileged tampering detectable, not to
  defeat a determined local attacker.

## `inspect` is diagnostics, not authorization

`license-tool inspect` verifies the signature and prints the payload for
**diagnostics only**. It performs **no** policy checks (time, device, product,
version, revocation). A successful `inspect` does **not** mean a license would
pass validation — always gate on `verify` / `LoadAndValidate`, never on
`inspect`.

## Deployment checklist

- [ ] Private keys live only on trusted issuer machines / a secrets manager or
      HSM; never in git, images, logs, or client builds.
- [ ] Clients embed only the required **public** keys; old public keys are kept
      in the ring across rotations.
- [ ] Public keys reach clients over a trusted channel (shipped with the signed
      binary, or a signed OTA update).
- [ ] Callers pass `ProductID` and `ProductVersion` whenever a product/version
      constraint may be present (version checks are fail-closed).
- [ ] The anti-rollback HMAC key is derived from a built-in secret **and** a
      device fingerprint (`DeriveRollbackKeyStrict`).
- [ ] The client branches on `license.CodeOf(err)` and offers recovery paths
      (renew, re-bind, re-import); it does not ignore verification errors.
- [ ] For high-value assets, pair offline verification with obfuscation and/or
      server-side checks and a signed OTA channel for revocation freshness.
- [ ] Gate on `verify` / `LoadAndValidate`, never on `inspect`.

## Reporting a vulnerability

Please report security issues privately to the maintainers of
`github.com/soulteary/grantseal` rather than opening a public issue.
