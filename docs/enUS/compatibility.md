# Client and signature compatibility

[中文](../zhCN/compatibility.md) · [Project policy](../../COMPATIBILITY.md) · [Key management](key-management.md) · [Migration](migration.md)

Software versions, envelope protocols and payload schemas are independent. Software v1.4.0 adds an experimental [protocol v3](protocol-v3.md) envelope. Both v3 and [protocol v2](protocol-v2.md) carry the same canonical business schema 2. A possible software v2.0.0 is future work. No future default or retirement date is assumed.

The [v1.5.0 development options](offline-policy.md) add `-policy-file` and list constraints.
Older CLIs need an upgrade for these flags. `migrate-check` requires `require-post-quantum`
or `require-hybrid` even when a more permissive mode has a v3 floor.

## Verification matrix

“Yes” means the suite is eligible. A trusted, enabled key, a valid signature and applicable license or list checks are still required.

| Client or policy | Ed25519 v2 | ML-DSA-44/65/87 v3 | Hybrid v3 |
| --- | --- | --- | --- |
| v1.3.0 client | Yes | No | No |
| v1.4.0 `legacy-only`, verification default | Yes | No | No |
| `legacy-compatible`, temporary overlap | Yes | Yes | Yes |
| `require-post-quantum` | No | Yes | Yes |
| `require-hybrid` | No | No | Yes |

- Use `-algorithm` for issuance and `-policy` for acceptance. Default issuance remains Ed25519. `verify` applies its policy to both the license and the supplied revocation list. `inspect`, `diff` and input verification in `renew` default to `legacy-compatible`. They do not authorize application access. `renew` requires the same target suite as the source. Use `migrate` for approved v2 to v3 transitions.
- `license.VerifyFile` and a manager built without an option retain the v2 default. Use `VerifyFileWithPolicy` or `WithSignaturePolicy` to opt in. An explicitly supplied empty or unknown mode rejects all documents.
- In Go, `MinProtocolVersion`, `AllowedAlgorithms` and `RetireAt` further restrict the selected mode. A nil allowlist adds no restriction, an explicit empty slice rejects every suite. Unknown algorithms, key conflicts, missing components and malformed signatures are errors. Never infer trust from unverified metadata, retry another algorithm, or automatically issue v2 after a failed v3 request.
- A legacy client cannot validate a composite by extracting its Ed25519 component. Upgrade clients first. During a controlled overlap, retain separately authorized v2 records only for identified legacy devices. Track and retire them explicitly. A partially updated fleet remains exposed to every suite it still trusts.
