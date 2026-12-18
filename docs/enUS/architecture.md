# Architecture

[English](./architecture.md) | [中文文档](../zhCN/architecture.md) — back to the [project README](../../README.md)

Related docs: [README](./README.md) · [quality & coverage](./quality.md) · [performance](./performance.md) · [security](../../SECURITY.md)

This document describes the trust boundaries, on-the-wire envelope format, the
exact verification order, revocation and offline freshness, and the device
fingerprint scheme. It reflects the code in `pkg/license` and `pkg/fingerprint`.

## Trust boundaries

A trusted issuer manages private keys and order approval. `internal/issuer`
handles issuance, and `internal/suite` implements suite selection and composite
encoding using standard-library primitives. Clients verify with `pkg/license`.
Public keys and policy come from a trusted update channel. Licenses and signed
revocation lists may travel over untrusted media.

Key properties:

- **Private-key isolation.** Clients import only `pkg/license`; `internal/issuer`
  is unimportable outside the module's issuer tree. CI scans the final release
  archives for key material and enforces an archive allowlist.
- **Untrusted input.** The client treats the license file, the revocation list,
  the local rollback state file, and the system clock as untrusted. No untrusted
  data may mutate trusted state before its signature is proven authentic (see
  [Verification order](#verification-order)).
- **Fingerprint privacy.** Raw hardware identifiers never leave
  `pkg/fingerprint`; only the hash and category names are exposed.

## Envelope format

> The **normative, frozen** machine-protocol specification for the v2 wire
> format — canonicalization, envelope/payload grammar, signature input, domain
> separators, Base64URL/timestamp/integer limits, and the freeze statement —
> lives in [`protocol-v2.md`](./protocol-v2.md). This section is a summary; when
> it and `protocol-v2.md` disagree, `protocol-v2.md` (and the golden tests) win.

The v2.0.0 candidate defaults to the [v3 envelope](protocol-v3.md). Its signature
binds protocol, purpose, suite, key ID and the full canonical schema 2 claims.
Hybrid carries one complete composite signature. Both parts must verify under
the [client policy](compatibility.md).

The default license uses the following six fields. Values in angle brackets
illustrate the encoding. A list uses `"purpose": "revocation"` and a separate
signing domain. See the [public fixtures](../../pkg/license/testdata/v3/) for complete files.

```json
{
  "protocol_version": 3,
  "algorithm": "ML-DSA-65",
  "key_id": "k1",
  "purpose": "license",
  "payload": "<Base64URL(canonical schema 2 claims)>",
  "signatures": ["<Base64URL(ML-DSA-65 signature)>"]
}
```

With an explicit legacy policy, a v2 license uses the following JSON `Envelope`.

```json
{
  "algorithm": "Ed25519",
  "key_id": "k1",
  "payload": "<Base64URL(canonical payload bytes)>",
  "signature": "<Base64URL(Ed25519 signature over v2 domain and payload bytes)>"
}
```

- `payload` contains the canonical sorted-key JSON. The verifier authenticates
  the bytes received and checks equality with the re-encoded canonical claims.
- `signature` authenticates the v2 license domain and canonical payload with Ed25519.
- Both `payload` and `signature` are parsed as **URL-safe Base64 only**;
  standard-alphabet Base64 (with `+`/`/`) is rejected.
- `ParseEnvelope` enforces the 64 KiB size cap, uses `DisallowUnknownFields`,
  rejects trailing data, and requires all four fields to be non-empty.

A protocol v2 revocation list uses the analogous `RevocationEnvelope` wrapping a signed
`RevocationList{schema_version, list_id, sequence, issued_at, expires_at,
key_id, revoked_license_ids}`. Its current `schema_version` is `2`
(`RevocationSchemaVersion`); see [`protocol-v2.md`](./protocol-v2.md) §4.4 for
the full field grammar.

### Golden vectors carry no private key

The test suite pins **golden envelope vectors** — fixed `(public key, canonical
payload, signature)` triples — and asserts that verification succeeds and that
the canonical bytes are byte-for-byte stable. These vectors embed **only public
keys**: a private key is never required to *verify*, so it never appears in a
fixture. This both documents the wire format and guards against accidental
changes to canonicalization. See [quality](./quality.md) for the vector list.

Concretely, `TestCanonicalBytesGoldenVectors` in
[`pkg/license/canonical_golden_test.go`](../../pkg/license/canonical_golden_test.go)
pins the exact canonical byte sequence for several payloads, so any change to key
sorting, HTML escaping, number fidelity, or null handling fails the test.

## Verification order

1. `Manager.LoadAndValidate` reads a file of at most 64 KiB, obtains trusted time and requires an expected product by default.
2. Parse the envelope strictly. Check the protocol, purpose and suite against trusted policy and key metadata. Reject disabled or revoked keys.
3. Verify the signature and check the payload, key ID, issuance window, canonical encoding and business schema.
4. If [required](offline-policy.md), check the signed revocation provider, list ID, minimum sequence and current validity window. Check field constraints, issuance time, revocation, product, activation, version and device. Evaluate expiry and grace.
5. For eligible trials and subscriptions, check and persist rollback state if configured. Return a read-only result.

If the anti-rollback state file is corrupt, the policy is fail-closed by
`license_type`: `trial`/`subscription` are rejected
(`LICENSE_STATE_INTEGRITY_FAILURE`) and the corrupt state is **never silently
reset**. A time-independent `lifetime` license does **not** participate in
anti-rollback at all — the state file is neither read, written, nor reset for
it — so a corrupt state can never deny a lifetime license (by design). Every
failure path returns a stable `LICENSE_*` code; malformed input returns an error
on every supported entry point instead of panicking (continuously fuzz/race
verified in CI).

## Revocation & offline freshness

- Authenticate lists independently, optionally using a separate keyring. V2
  checks key windows at verification time, v3 at the signed issuance time.
  `LoadRevocationListWithSignaturePolicy` enforces list and signature policies.
  A custom `RevocationProvider` is trusted by the caller. Signed and outer key
  IDs must match. `MaxRevokedIDs` caps the entry count.
- Both protocols carry a schema 2 list with `list_id`, a monotonically increasing `sequence`,
  `issued_at`, and `expires_at` inside the signed body. Four distinct
  properties are enforced independently, in order:
  1. **Signature authenticity** — verify the selected suite under the dedicated
     revocation domain.
  2. **Static structural invariants** — enforced **unconditionally** by
     `validateRevocationV2Static` after authentication and before any
     time-relative check, and NOT relaxed by `WithoutFreshness`:
     `schema_version == 2`, non-empty `list_id`, `sequence > 0`, non-zero
     `issued_at`, non-nil `expires_at`, and `expires_at` strictly after
     `issued_at`. Any violation is `LICENSE_MALFORMED`. So the *presence and
     ordering* of `issued_at`/`expires_at` is a hard requirement even for an
     offline archived replay.
  3. **Distribution freshness** (time-relative) — `issued_at` must not be in the
     future beyond skew (`LICENSE_REVOCATION_FROM_FUTURE`) and the list must not
     be past `expires_at` / older than any configured `MaxAge`
     (`LICENSE_REVOCATION_EXPIRED`). This is the ONLY layer governed by
     `RevocationPolicy.RequireFresh` (defaults to **true**);
     `RevocationPolicy.WithoutFreshness()` is the explicit, deliberate opt-out
     for replaying an archived list and relaxes *only* this layer.
  4. **Local anti-replay** — the client persists the highest accepted `sequence`
     per `list_id` as a high-water mark, and this runs even under
     `WithoutFreshness`. A list whose sequence is lower than the last accepted
     one is rejected (`LICENSE_REVOCATION_STALE`); reusing a sequence with
     different content is rejected as a rollback
     (`LICENSE_REVOCATION_ROLLBACK`). If the local state file is tampered with,
     the check fails closed (`LICENSE_REVOCATION_STATE_INTEGRITY_FAILURE`).
- **Single-process writer for revocation state.** The
  `RevocationStateStore` concurrency guarantees hold **within a single
  process**. `FileRevocationStateStore` coordinates multiple in-process
  instances that share a path via a package-level per-path lock, but it takes
  **no OS-level file lock**, so it is **not** safe against concurrent writers in
  separate processes writing the same state file. The interface is a
  **pluggable backend**: `CheckAndSaveRevocationState` must perform the whole
  read→classify→write decision atomically, so multi-process/multi-instance
  deployments should implement it over a store with cross-process serializable
  compare-and-set (SQLite `UPDATE ... WHERE sequence < ?`, Redis `WATCH`/`MULTI`
  or Lua, or an RDBMS `SELECT ... FOR UPDATE`), preserving the exact
  stale/rollback/idempotent classification. `FileRevocationStateStore` is the
  reference single-writer implementation; `NewFileRevocationStateStoreExclusive`
  is an optional in-process guardrail that fails closed on an accidental
  duplicate in-process writer (released via `Close`) but cannot see a second OS
  process. Deploy a single writer process, use a custom atomic backend, or split
  into read-only replicas plus one writer. See the root `SECURITY.md` for the
  race sequence and the three deployment shapes.
- **Legacy v1 lists lack replay protection.** Accepting them requires a
  signature policy allowing Ed25519 v2 and `RevocationPolicy.AllowLegacyV1Revocation()`.
  Creating them requires `-algorithm ed25519 -v1`. Protocol v3 always requires schema 2.
- **Offline freshness limit.** A client still enforces only the revocation list
  it currently holds; without a newer signed list it cannot learn about newer
  revocations. The freshness window bounds how stale a held list may be, but
  distribution of newer lists is out of band.

### Roadmap fields / mechanisms (not yet implemented)

The following are **not** implemented today and are called out so nobody depends
on them:

- **Online revocation / OTA distribution** of signed revocation lists and
  public-key updates. *Roadmap.*
- **Network-backed `TrustedTimeProvider`** for authoritative time instead of the
  local clock. *Roadmap.*
- **Device re-binding endpoint** for moving a license between machines. *Roadmap.*

## Device fingerprint

`pkg/fingerprint` builds a stable, privacy-respecting device fingerprint:

1. **Collect** platform hardware identifiers (Linux/macOS/Windows + a fallback).
   Each is a `Component{Category, value}` where `value` is unexported so raw
   identifiers cannot leak via reflection/JSON/logging.
2. **Normalize** each value: trim, lowercase, collapse internal whitespace.
3. **Canonicalize**: drop empties, sort deterministically by `(category, value)`,
   prefix with the product namespace and a NUL separator, and join
   `category=value` lines with `\n`.
4. **Hash**: SHA-256 by default, or HMAC-SHA256 when a key is supplied
   (`ComputeHMAC`). The plain and keyed digests carry a `sha256:` /
   `hmac-sha256:` algorithm tag, and the whole value is prefixed with a
   versioned scheme tag `fp:v<N>:` (e.g. `fp:v1:sha256:<hex>`,
   `fp:v2:hmac-sha256:<hex>`) so the value persisted into a license's
   `device_ids` records exactly which fingerprint scheme produced it. This lets
   the version-agnostic default (`ComputeDefault`) evolve without silently
   invalidating already-issued device bindings, and keeps plain vs. keyed and v1
   vs. v2 outputs mutually unambiguous.

Properties and caveats:

- **Order-independent, namespace-scoped.** The canonical form sorts components
  and includes the product namespace, so two products on the same device get
  different fingerprints and component order does not matter.
- **The hash is an identity signal, not a secret.** It provides device
  *identity*, not authentication.
- **`RequestCode`** derives a short, uppercase, dash-grouped code from the
  fingerprint for activation/support flows; it is deterministic per
  namespace+device.
- **Drift** is expected in VMs/containers or after hardware changes/reinstalls
  and can cause `LICENSE_DEVICE_MISMATCH`; provide a re-binding / support path.
- **Fail-closed.** If no usable hardware information is available the package
  returns `ErrInsufficientInfo`; it never fabricates a random identifier.
