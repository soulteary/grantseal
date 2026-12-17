# Grantseal v1.4.0 release notes · Draft

[简体中文](../zhCN/release-notes-v1.4.0.md) · [Changelog](../../CHANGELOG.md)

Grantseal adds opt-in post-quantum signing for offline licenses and revocation lists. The library and CLI use only the Go standard library. **Protocol v3 is experimental.** The existing v2 format, Ed25519 defaults and public v1 Go API remain available. Upgrading the binary alone does not enable post-quantum verification.

## Changes for operators

- Choose ML-DSA-44, ML-DSA-65 or ML-DSA-87 with `-algorithm`. Evaluate ML-DSA-65 first for new long-lived deployments. The `hybrid` suite uses the RFC 10073 ML-DSA-65 + Ed25519 composite. Both components must verify. Check `algorithms -json` on the actual build before issuing.
- Bind protocol version, purpose, suite, key ID and canonical business data to the signature. [Protocol v3](protocol-v3.md) keeps the schema 2 payload. License and revocation signatures use distinct domains.
- Use typed public keys and set a trusted [verification policy](compatibility.md). The Go API can restrict suites, set a minimum protocol and retire algorithms on a schedule. The same policy applies to signed revocation lists.
- Use the updated CLI for offline device requests, order checks, individual and batch issuance, same-suite renewal, change comparison and JSON inspection. `inspect` checks authenticity. Use `verify` to make licensing decisions. New error codes include `LICENSE_SIGNATURE_POLICY` and `LICENSE_MIGRATION_DENIED`.

## Upgrade order

Deploy compatible clients and new public keys first. Test existing files under `legacy-compatible`. Reissue only after an independent order approval and a current signed revocation list pass `migrate -dry-run`. Migration preserves the original issuance time, expiry, identity, device binding and entitlements. Check the destination key's time window. Distribute a freshly signed list with an increased sequence, confirm device adoption, then require `require-post-quantum` or `require-hybrid` and retire old trust. Follow the [migration guide](migration.md) for exact inputs and controls.

## Before production rollout

Budget for larger files. On the [measured workload](performance.md), a 678-byte v2 license became 5,064 bytes with ML-DSA-65. Validate your maximum orders and list sizes on each target. Timing measurements cover Apple M5 ARM64 only. Keep keys, approval records, clocks and offline updates under trusted control. Old clients reject v3 and may continue accepting old files.

This draft makes no certification or independent audit claim. Before promoting v3 to a default in a future v2.0.0 software release, independently review the format and implementation, validate target hardware and rollback procedures, and publish a Go module and legacy-policy migration plan. No retirement date is set.
