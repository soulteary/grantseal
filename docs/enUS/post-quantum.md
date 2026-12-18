# Post-quantum signatures for offline licenses

[中文](../zhCN/post-quantum.md) · [Compatibility](compatibility.md) · [Migration](migration.md) · [Key management](key-management.md)

**ML-DSA-65 is the default signing suite in Grantseal v2.0.0.**
The verification default accepts all three ML-DSA parameter sets and the hybrid suite.
See the [upgrade and verification guide](v2-readiness.md) for migration steps and interoperability checks.
The project selected ML-DSA-65 to balance storage and security margin. Go's general-purpose guidance favors ML-DSA-44. Measure on your target devices before committing.

## Why plan ahead?

A machine installed today may still trust the same verification keys a decade from now. RSA signatures depend on assumptions about integer factorization. Ed25519 uses elliptic-curve discrete logarithms. Both face a future threat from a sufficiently capable quantum computer. Grantseal supports standalone Ed25519 in protocol v2 and has no RSA mode. ML-DSA uses module lattices and is designed to resist known classical and quantum attacks. Neither this design nor a specific migration deadline predicts when such a computer might exist.

AI can help review implementations, generate test cases and organize an inventory. An AI-generated claim about a mathematical breakthrough needs independent review and reproduction. It cannot justify accepting a failed signature or retiring keys without an approved transition. The concern here is future forgery of trusted records. License contents remain readable today.

## Select a signature suite

| CLI name | Protocol | Public key bytes | Signature bytes | Use |
| --- | --- | ---: | ---: | --- |
| `ed25519` | v2 | 32 | 64 | Existing installations during transition |
| `ml-dsa-44` | v3 | 1,312 | 2,420 | Constrained links and storage, FIPS 204 category 2 |
| `ml-dsa-65` | v3 | 1,952 | 3,309 | New long-lived installations, category 3 |
| `ml-dsa-87` | v3 | 2,592 | 4,627 | Category 5 requirements, larger files and higher resource budget |
| `hybrid` | v3 | 1,984 | 3,373 | Transition requiring both ML-DSA-65 and Ed25519 |

These are raw lengths. Padded Base64URL adds about one third, then JSON and claims add further bytes. Test maximum orders, keyring size, revocation imports and startup latency using the [benchmark report](performance.md). A license still has a 64 KiB limit. Inventorying an algorithm with `algorithms` does not guarantee availability in the linked cryptographic module.

Grantseal uses Go 1.27.5. [Go 1.27](https://go.dev/doc/go1.27) introduced [crypto/mldsa](https://pkg.go.dev/crypto/mldsa). The frozen Go Cryptographic Module v1.0.0 lacks ML-DSA support. Module v1.26.0 and later support the package. Check `available` in `algorithms -json` on the deployed binary. If the required suite is unavailable, stop and check the build configuration. Never retry with Ed25519.

The hybrid suite uses RFC 10073's `id-MLDSA65-Ed25519-SHA512` composite with fresh independent components. Both parts of a single signature must verify. Grantseal carries the raw composite inside its [v3 envelope](protocol-v3.md). It does not implement an X.509 certificate service. ML-KEM is for key establishment and cannot replace a document signature. This implementation makes no FIPS 140 certification claim.

## Issue and verify a test order

Run from a clean repository root on a trusted test issuer. This isolated example uses `k1` from the sample order. Allocate unique IDs for real deployments and separate revocation signing from license issuance. Distribute only approved public keys, licenses and lists.

```bash
go run ./cmd/license-tool algorithms -json
go run ./cmd/license-tool keygen -algorithm ml-dsa-65 -key-id k1 -out-dir ./_keys/pq
go run ./cmd/license-tool lint -algorithm ml-dsa-65 -config examples/issue-config.json -json
go run ./cmd/license-tool issue -algorithm ml-dsa-65 -config examples/issue-config.json \
  -key ./_keys/pq/k1-private.key -out pq.lic
go run ./cmd/license-tool revoke-list -algorithm ml-dsa-65 -key ./_keys/pq/k1-private.key \
  -key-id k1 -list-id acme-app -sequence 1 -ttl 24h -ids lic_demo_revoked -out pq.rev
go run ./cmd/license-tool inspect -policy require-post-quantum -license pq.lic \
  -key-id k1 -pubkey ./_keys/pq/k1-public.key -json
go run ./cmd/license-tool verify -policy require-post-quantum -product acme-app -version 1.4.0 \
  -key-id k1 -pubkey ./_keys/pq/k1-public.key -license pq.lic -revocation pq.rev -json
```

Expect `LICENSE_OK`, `protocol_version: 3` and `algorithm: ML-DSA-65`. Inspection verifies authenticity for diagnostics. Only verification evaluates product, time, version, device and supplied revocation constraints. Grantseal v2.0.0 also accepts this example if `-policy` is omitted. In v1.5.0, specify the policy explicitly for `verify`. Never retry with a weaker preset.

## Pin the expected suite in Go

Import `github.com/soulteary/grantseal/v2/pkg/license`. Supply public key text from a trusted release. The example pins ML-DSA-65 and omits revocation checks. Check the returned error before using any feature.

`Config.Revocation` supplies an optional provider. To require a specific signed list on every validation, load it with `RevocationPolicy.WithList` and use `NewManager` with `WithSignaturePolicy`, `WithRevocation` and `WithRequiredRevocation`. See [offline client policy](offline-policy.md).

```go
func verifyOrder(path, trustedPublicKey string) (license.ValidationResult, error) {
    return license.VerifyFileWithPolicy(path, license.Config{
        ProductID: "acme-app", Version: "1.4.0",
        KeyID: "k1", PublicKey: trustedPublicKey,
    }, license.SignaturePolicy{
        Mode: license.RequirePostQuantum, MinProtocolVersion: 3,
        AllowedAlgorithms: []license.Algorithm{license.AlgorithmMLDSA65},
    })
}
```

## Standards and scope

- [NIST FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) specifies ML-DSA.
- [NIST IR 8547, October 2026](https://doi.org/10.6028/NIST.IR.8547) describes transition planning.
- [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html) defines the composite algorithms, encodings and key-use constraints.
- [Go crypto/mldsa](https://pkg.go.dev/crypto/mldsa) documents the standard library implementation.
- [Security limits](SECURITY.md) cover client modification, compromised keys, clock trust and stale offline state.
