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

- **Private-key isolation.** Deploy verification code and public keys on clients.
  The `license-tool` binary includes issuer commands. Go limits imports of
  `internal/issuer` to its parent tree. CI checks that the example client and
  benchmark tool do not depend on that package.
- **Untrusted input.** Authenticate signed files before advancing their
  respective rollback state. The default clock reads local system time. Use
  `WithClock` to supply a trusted time source.
- **Fingerprint privacy.** Distribute only the derived fingerprint or request
  code. Keep raw hardware identifiers out of logs and support records.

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

### Reproducible test vectors

The [v3 fixtures](../../pkg/license/testdata/v3/) contain only public keys for
verification. The [v2 cross-language vectors](../../pkg/license/testdata/vectors/v2/)
also publish an Ed25519 test seed (`seed_hex`) for reproducible signatures.
Anyone can sign with that seed. Never trust a fixture key in production.

Concretely, `TestCanonicalBytesGoldenVectors` in
[`pkg/license/canonical_golden_test.go`](../../pkg/license/canonical_golden_test.go)
pins the exact canonical byte sequence for several payloads, so any change to key
sorting, HTML escaping, number fidelity, or null handling fails the test.

## Verification order

1. `Manager.LoadAndValidate` reads a file of at most 64 KiB, obtains trusted time and requires an expected product by default.
2. Parse the envelope strictly. Check the protocol, purpose and suite against trusted policy and key metadata. Reject disabled or revoked keys.
3. Verify the signature. Decode the payload, check the v3 claims schema if applicable, then verify key ID, issuance window and canonical encoding.
4. Recheck the signature policy for a signed revocation provider. If a list is [required](offline-policy.md), check its source, ID, minimum sequence and current validity window. Validate the license schema, field constraints, issuance time, revocation, product, activation, version and device. Evaluate expiry and grace.
5. For eligible trials and subscriptions, check and persist rollback state if configured. Return a read-only result.

With a configured rollback store, corrupt clock state causes
`LICENSE_STATE_INTEGRITY_FAILURE` for `trial` and `subscription` licenses.
The verifier leaves the corrupt file intact. A `lifetime` license skips this
clock state check. Key revocation, algorithm retirement and required list
validity still apply.

## Revocation & offline freshness

- **Signature and key validity.** `LoadRevocationList` and
  `LoadRevocationListWithPolicy` default to v3. Use
  `LoadRevocationListWithSignaturePolicy` to select an explicit legacy policy.
  Lists use their own signing domain and may use a separate keyring.
  For v2 lists, check the key window at verification time. For v3 lists and
  licenses under either protocol, use the signed `issued_at`. The key IDs must match,
  and `MaxRevokedIDs` limits list size.
- **Schema 2.** An unsupported schema returns `LICENSE_UNSUPPORTED_SCHEMA`.
  Schema 2 requires a non-empty `list_id`, positive `sequence`, nonzero
  `issued_at` and an `expires_at` strictly later than `issued_at`. Violations
  return `LICENSE_MALFORMED`. `WithList` pins the ID and minimum sequence.
- **Freshness.** By default, loading an unpinned list permits clock skew.
  `WithList` enforces `[issued_at, expires_at)` without skew.
  `MaxAge` can impose a shorter limit. For archive replay, `WithoutFreshness()`
  skips these time checks on load. Setting `RequireFresh: false` alone has no
  effect. `WithRequiredRevocation` still requires a verified signed list and
  checks its ID, minimum sequence and strict window at each validation.
- **Local replay protection.** Configure `RevocationPolicy.StateStore` to
  remember the highest sequence for each list ID across loads. This check
  remains active with `WithoutFreshness()`. It rejects a lower sequence
  (`LICENSE_REVOCATION_STALE`) or equal sequence with different canonical
  content (`LICENSE_REVOCATION_ROLLBACK`). Without a store, the SDK keeps no
  such history. The CLI uses a separate [signed checkpoint](offline-policy.md)
  when `-revocation-state` is set.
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
- **Legacy schema 1 lists lack replay protection.** Loading one requires a
  policy allowing Ed25519 v2, `MinProtocolVersion == 0`,
  `RevocationPolicy.AllowLegacyV1Revocation()` and no list pin. These lists
  cannot satisfy `WithRequiredRevocation`. Creating them requires
  `-algorithm ed25519 -v1`. Protocol v3 always requires schema 2.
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

The fingerprint version is independent of the signature protocol.
`pkg/fingerprint` trims each value, lowercases it and collapses internal
whitespace. The selected components depend on the scheme.

- **v2 (default).** `ComputeDefault` and `ComputeHMACDefault` filter empty
  values and known placeholders, then select a single primary component by
  platform priority. `RequestCodeDefault` uses v2.
- **v1.** `Compute` and `ComputeHMAC` use all non-empty components, sorted by
  category and value. `RequestCode` uses v1.

Both schemes prefix newline-separated `category=value` lines with the product
namespace and a NUL. The default digest is SHA-256. The HMAC variants use
HMAC-SHA256 with a non-empty key. The `device_ids` values record both the
scheme and digest, for example `fp:v2:sha256:<hex>`. Match existing bindings
using their recorded scheme and, for HMAC, the original key. A fingerprint
identifies a device but cannot authenticate it by itself.

- **Drift** is expected in VMs/containers or after hardware changes/reinstalls
  and can cause `LICENSE_DEVICE_MISMATCH`; provide a re-binding / support path.
- **Fail-closed.** If no usable hardware information is available the package
  returns `ErrInsufficientInfo`; it never fabricates a random identifier.
