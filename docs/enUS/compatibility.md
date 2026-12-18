# Client and signature compatibility

[中文](../zhCN/compatibility.md) · [Project policy](../../COMPATIBILITY.md) · [Key management](key-management.md) · [Migration](migration.md)

The [v2.0.0 software candidate](v2-readiness.md) defaults to [protocol v3](protocol-v3.md),
introduced in v1.4.0. The v3 signing inputs and the frozen [protocol v2](protocol-v2.md)
remain unchanged. Both use business schema 2. Existing files need no conversion if
the verifier has a matching trusted key and a policy allowing the original suite.
A deployment sets its own retirement dates.

The [v1.5.0 options](offline-policy.md) add `-policy-file` and list constraints.
Older CLIs need an upgrade for these flags. `migrate-check` requires `require-post-quantum`
or `require-hybrid` even when a more permissive mode has a v3 floor.

## Verification matrix

“Yes” means the suite is eligible. A trusted, enabled key, a valid signature and applicable license or list checks are still required.

| Client or policy | Ed25519 v2 | ML-DSA-44/65/87 v3 | Hybrid v3 |
| --- | --- | --- | --- |
| v1.3.0 client | Yes | No | No |
| `legacy-only` (v1.4–1.5 verification default) | Yes | No | No |
| `legacy-compatible`, temporary overlap | Yes | Yes | Yes |
| `require-post-quantum` (software v2 default) | No | Yes | Yes |
| `require-hybrid` | No | No | Yes |

## CLI and Go migration

- New key generation and issuance default to `-algorithm ml-dsa-65`. Verification defaults to `-policy require-post-quantum`.
  `algorithms -json` exposes `default_algorithm` and `default_policy`. Accepting
  only ML-DSA-65 requires an [explicit allowlist](offline-policy.md).
- `verify` applies its policy to the license and supplied revocation list. The
  same default applies to `inspect`, `diff` and input verification in `renew`.
  These commands do not grant access. Pass `-policy legacy-only` to check v2,
  or `-policy legacy-compatible` for a v2 to v3 comparison.
- Use `-algorithm ed25519` for legacy keys and issuance. For v2 renewal, keep
  that algorithm and choose `-policy legacy-only` or a trusted overlap policy
  allowing Ed25519. Renewal preserves the original suite. To switch from v2
  to v3 use `migrate` with an explicit target suite and issuer approval.
- Update Go imports to `github.com/soulteary/grantseal/v2/pkg/license` and
  `github.com/soulteary/grantseal/v2/pkg/fingerprint`. In this module the
  defaults are `license.DefaultAlgorithm` and `license.DefaultPolicyMode`.
  `NewManager`, `VerifyFile`, `LoadRevocationList` and `LoadRevocationListWithPolicy`
  require post-quantum signatures by default. The last function controls list
  constraints independently of the signature policy.
- For existing Ed25519 deployments, supply `license.SignaturePolicy{Mode: license.LegacyOnly}`
  to `WithSignaturePolicy`, `VerifyFileWithPolicy` and
  `LoadRevocationListWithSignaturePolicy` as applicable. Use `LegacyCompatible`
  only for a controlled overlap. An explicitly empty or unknown mode rejects all files.
  `Verifier.Verify` is the low-level v2-only API. For byte-oriented checks use
  `VerifyDocument` with a trusted policy. Neither performs entitlement validation.
- In Go, `MinProtocolVersion`, `AllowedAlgorithms` and `RetireAt` further restrict the selected mode. A nil allowlist adds no restriction, an explicit empty slice rejects every suite. Unknown algorithms, key conflicts, missing components and malformed signatures are errors. Never infer trust from unverified metadata, retry another algorithm, or automatically issue v2 after a failed v3 request.
- A legacy client cannot validate a composite by extracting its Ed25519 component. Upgrade clients first. During a controlled overlap, retain separately authorized v2 records only for identified legacy devices. Track and retire them explicitly. A partially updated fleet remains exposed to every suite it still trusts.
