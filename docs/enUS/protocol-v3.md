# Grantseal v3 signature envelope

[中文](../zhCN/protocol-v3.md) · [Frozen v2](protocol-v2.md) · [Test vectors](../../pkg/license/testdata/v3/) · [Client policies](compatibility.md)

**Stable wire profile for Grantseal v2.0.0.** Version 1.4 introduced these bytes as an opt-in profile. Existing conforming v3 documents remain valid under the same trusted keys and policy. New issuance defaults to ML-DSA-65. The default verifier accepts all four v3 suites with matching trusted keys. [Verification guide](v2-readiness.md). The outer protocol identifies the signature construction. The inner `schema_version` identifies the business record. A software version, an envelope version and a claims schema are independent numbers.

## Grammar

Each file is one UTF-8 JSON object. Require exactly these six fields, case sensitive, each appearing once. Reject trailing values, unknown keys, duplicates at any depth and type coercion. Object field order and outer whitespace have no meaning.

| Field | Type and rule |
| --- | --- |
| `protocol_version` | JSON integer `3` |
| `algorithm` | Exact wire identifier from the table below |
| `key_id` | The trusted key selector, matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` |
| `purpose` | `license` or `revocation`, equal to the operation requested by the caller |
| `payload` | Padded Base64URL of nonempty canonical claims bytes |
| `signatures` | Array containing exactly one padded Base64URL string. The composite is one indivisible signature. The entire JSON array token may occupy at most 8,192 bytes. |

Use the RFC 4648 URL alphabet, include exactly the padding needed and require zero unused bits. No embedded spaces, CR or LF. Decode the payload once for both authenticity and interpretation. Reject files over 65,536 bytes for a license or 4,194,304 bytes for a list before parsing. These limits include JSON, encoded data, indentation and any trailing newline. The CLI reserves a byte for a newline. The file reader also bounds actual reads. Neither the document nor a key chooses the applicable file limit.

`schema_version` inside the payload must be `2` for **both** purposes. Use the field grammar, type limits, timestamp and canonicalization rules in [v2 sections 2, 4, 8 and 10](protocol-v2.md). Preserve array order. Sort object members by UTF-8 key bytes. Encode integers exactly, omit empty optional fields as specified by the Go types, and do not add whitespace or normalize Unicode. Follow Go's JSON string escapes with HTML escaping off, including escapes for U+2028 and U+2029. Do not substitute a generic JCS implementation. The signed `key_id` inside the payload must match the outer identifier. The list cap is 100,000 IDs.

## Exact input and suite bindings

Let `P` be the decoded canonical bytes. In this notation `||` concatenates bytes, `00` is a single zero byte, and strings are ASCII with no implicit terminator. The purpose selects one domain. No other selector is permitted.

```text
D = "grantseal/license/v3" || 00       (license)
D = "grantseal/revocation/v3" || 00    (revocation)
M = D || algorithm || 00 || key_id || 00 || P
```

Version 3 selects the literal `/v3` in the prefix. A different outer version must fail before computing this input. Use the exact wire name in `M`. The CLI alias, Base64 text, outer JSON serialization, array syntax and a file's final newline are never part of `M`. Verify against the carried bytes, then strictly decode and re-encode `P` and require byte equality. Never verify against a repaired or normalized payload.

| Wire identifier | Public bytes | Seed bytes | Signature bytes | Operation on M |
| --- | ---: | ---: | ---: | --- |
| `ML-DSA-44` | 1,312 | 32 | 2,420 | Pure ML-DSA-44 |
| `ML-DSA-65` | 1,952 | 32 | 3,309 | Pure ML-DSA-65 |
| `ML-DSA-87` | 2,592 | 32 | 4,627 | Pure ML-DSA-87 |
| `MLDSA65-Ed25519-SHA512` | 1,984 | 64 | 3,373 | RFC 10073 OID 1.3.6.1.5.5.7.6.48 |

Single ML-DSA suites use [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) with empty context and ordinary message signing. Go's issuer uses randomized signing. No external prehash, external μ or HashML-DSA mode is selected. Deterministic verification does not imply identical signatures across issuances.

### Composite

[RFC 10073 sections 2–6](https://www.rfc-editor.org/rfc/rfc10073.html) define the construction and permit raw encodings. Use an empty application context. For interoperability the representative is

```text
L = "COMPSIG-MLDSA65-Ed25519-SHA512"
R = "CompositeAlgorithmSignatures2025" || L || 00 || SHA-512(M)
```

Verify ML-DSA-65 over `R` with context `L`, and pure [RFC 8032 Ed25519](https://www.rfc-editor.org/rfc/rfc8032.html) over `R` without a context. Require both. The first 3,309 signature bytes are ML-DSA and the last 64 are Ed25519. Raw public keys are 1,952 then 32 bytes. Private seeds are independently generated 32-byte values in the same order. Do not split a composite into standalone keys or share components across composites. When rotating, generate a new pair and use a new ID. Replacing just one component under the same ID is rejected. The ring can compare only keys it still holds. No DER, OID bytes, per-component headers or secondary signature entries are carried in the file.

The key file is a single ASCII line. Use `grantseal-public-v3:` or `grantseal-private-v3:` followed by the exact wire identifier, a colon and padded Base64URL of the raw public bytes or seeds. The application binds the trusted public key to its ID separately. A file label is not a trust anchor. The classic untagged public key is exclusively Ed25519 v2.

## Acceptance and updates

1. Bind purpose, allowed protocols, key ring, suite allowlist and retirement deadlines in trusted client configuration. Check outer grammar and exact suite. A missing protocol field can only select the separate legacy grammar where policy permits. Never retry with a lower protocol after an error.
2. Require a matching enabled, non-revoked key and verify `M`. Enforce schema, authenticated key ID, canonical equality and the issuance window using signed `issued_at`. Apply algorithm retirement at trusted verification time.
3. Check license product, time, version, device and revocation policy before granting rights. Advance any configured clock rollback state only after a trial or subscription passes these checks. Inspection and metadata routing do not grant rights.
4. For lists, check the signed list ID, sequence, dates, entry limit and freshness. V3 requires schema 2. Advance the sequence when re-signing with a different key. To reject lower sequences and same-sequence changes across loads, retain trusted history using `RevocationPolicy.StateStore` or the [CLI checkpoint](offline-policy.md). A sequence floor alone cannot detect changes at the same sequence. Deliver lists and trust settings through an authenticated update channel.
5. Reserve further suites, purposes and signature array shapes for a reviewed extension. Old parsers must reject them. Device requests, approval records and HMAC-protected local state do not become signed v3 files.

## Interoperability

The [fixture directory](../../pkg/license/testdata/v3/) contains a historical Ed25519 pair and four v3 pairs with public keys only. Each case includes verification time, canonical UTF-8, Base64URL of `M`, a license and a list revoking that license. With an explicit legacy policy for the historical pair and a suitable v3 policy for the other pairs, a correct client returns `LICENSE_OK` without the list and `LICENSE_REVOKED` with it at the fixture time. The [Go tests](../../pkg/license/v3_vectors_test.go) check all four client modes. The [Python check](../../pkg/license/testdata/v3/verify.py) independently reconstructs these inputs and calls OpenSSL for each signature component. With `--live`, both Go and OpenSSL issue fresh test licenses and lists for verification by the other implementation. Python frames the composite and OpenSSL handles the two primitives. The reverse tests include rejection of wrong contexts and altered signatures. Applications must still enforce authorization policy.

Grantseal defines the transport and policy. [RFC 9955](https://www.rfc-editor.org/rfc/rfc9955.html) is informational guidance on hybrid signatures. [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205) specifies the distinct SLH-DSA family, which this profile does not implement. This profile does not imply X.509 interoperability or cryptographic module certification.
