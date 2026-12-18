# Grantseal v2.0.0

[简体中文](../zhCN/release-notes-v2.0.0.md) · [Upgrade guide](v2-readiness.md) · [Compatibility matrix](compatibility.md)

Grantseal v2.0.0 makes post-quantum signatures the default for offline licenses and revocation lists. The CLI and Go SDK use only the Go standard library. The software major version is 2, the default signature protocol is 3 and the business claims remain at schema 2.

## What changes on upgrade

| Operation | v1.5.0 | v2.0.0 |
| --- | --- | --- |
| Go module | `github.com/soulteary/grantseal` | `github.com/soulteary/grantseal/v2` |
| New signatures | Ed25519, protocol v2 | ML-DSA-65, protocol v3 |
| Default verification | `legacy-only` | `require-post-quantum` |

The default verifier accepts ML-DSA-44, ML-DSA-65, ML-DSA-87 and the hybrid suite with both ML-DSA-65 and Ed25519 signatures valid. Use `require-hybrid` to accept only that combination. Rotate both hybrid components together. The new defaults do not change the signed bytes of existing files.

## Upgrading an existing deployment

1. Update clients and install trusted public keys first. Go applications should update their module dependency and import paths. The [upgrade guide](v2-readiness.md) includes the exact commands.
2. For Ed25519-only verification select `-policy legacy-only`. Use `-policy legacy-compatible` for a controlled overlap. If you must issue legacy files, select `-algorithm ed25519` explicitly. Never switch policies automatically after a failed check.
3. Follow the [migration guide](migration.md) to reissue active licenses from approved records. Preserve the original terms and revocations. Advance any existing signed checkpoint under an authorized overlap policy before enforcing the new policy.
4. Verify the replacement on each device with `migrate-check`, then authorize with `verify` or the SDK. Retire legacy trust only after all affected clients have migrated. Keep the sequence floor and trust policy intact during rollback.

For new deployments, follow the [quick start](../../README.md#quick-start). To mandate a signed revocation list, configure the [offline policy](offline-policy.md) separately.

## Verification and performance

The [verification checks](v2-readiness.md) cover Go and OpenSSL in both signing directions, v1.5.0 interoperability across five suites, and ten years of offline operation using simulated time. The [Apple M5 benchmark](performance.md) recorded 113.08 µs for ML-DSA-65 in-memory validation, measured as the median of five per-run p50 values. The benchmark excludes disk I/O and fingerprint collection.
