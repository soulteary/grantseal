# Grantseal v2.0.0 upgrade and verification guide

[中文](../zhCN/v2-readiness.md) · [Protocol v3](protocol-v3.md) · [Upgrade steps](migration.md) · [Compatibility](compatibility.md)

Grantseal v2.0.0 makes protocol v3 the default for licenses and revocation lists. This guide explains how to upgrade a Go application from v1.5.0 and reproduce the verification tests.

## Default and compatibility decisions

Update both your module dependency and imports. Use `github.com/soulteary/grantseal/v2/pkg/license` and, if needed, `github.com/soulteary/grantseal/v2/pkg/fingerprint`. Applications that stay on v1 retain the v1 defaults. From your application's Go module, run the following with Go 1.27.5 or newer.

```sh
go get github.com/soulteary/grantseal/v2/pkg/license@v2.0.0
go list -m github.com/soulteary/grantseal/v2
```

- Signing defaults to ML-DSA-65. Verification requires post-quantum signatures for both licenses and signed revocation lists. Use an allowlist to restrict the verifier to ML-DSA-65 alone. Hybrid verification requires both components.
- Use `-policy legacy-only` for a legacy client or `-policy legacy-compatible` during an approved overlap. A legacy issuer must select `-algorithm ed25519`. Neither configured keys nor license contents relax the policy.
- `VerifyFile`, `NewManager`, `LoadRevocationList` and `LoadRevocationListWithPolicy` enforce the new default. For an overlap use `VerifyFileWithPolicy`, `WithSignaturePolicy` and `LoadRevocationListWithSignaturePolicy`. The low-level `Verifier.Verify(*Envelope, ...)` handles only the frozen v2 type. It does not validate entitlements. Use `Manager.Validate` for authorization.
- Rehearse deployment in [the documented order](migration.md). Ensure the target key's issuance window covers the original signed time. Preserve the entire revocation set and a separately trusted sequence floor across any software rollback. Do not lower a floor, reinitialize missing state or enable legacy mode as an automatic recovery step.

## Reproduce the verification checks

The [local measurements](performance.md) identify the exact revision used for benchmarking. Run these checks from the Grantseal repository root with Go 1.27.5 and Python 3. The last command requires an OpenSSL build supporting ML-DSA and context strings.

```sh
go test -count=1 ./internal/suite -run '^TestRFC(8032|10073AppendixE)$'
go test -count=1 ./pkg/license -run '^Test(PostQuantumInteropVectors|V2ModuleDefaults|HybridRotationReplacesBothComponents|EnvelopeV3StrictGrammar)$'
go test -race -count=3 ./pkg/license -run '^TestLongTermOfflineDrill$'
go test -count=1 ./cmd/license-tool -run '^Test(OfflineMigrationDrill|CLIDefaultSuite|CLILegacyRequiresExplicitSelection)$'
python3 -B scripts/check_v1_interop.py
python3 -B pkg/license/testdata/v3/verify.py --live
```

| Test area | Evidence and scope |
| --- | --- |
| Primitives | [Go suite adapter](../../internal/suite/), [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204), [RFC 8032 §7.1](https://www.rfc-editor.org/rfc/rfc8032.html#section-7.1) and [RFC 10073 Appendix E](https://www.rfc-editor.org/rfc/rfc10073.html#appendix-E). Check parameter sizes, empty contexts for standalone ML-DSA and failure when a primitive is unavailable. |
| Composite | [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html) §§2–4, 6 and 9.3. Verify the label, context, message representative, component order and independent generation. [Key registration](../../pkg/license/verification_key.go) rejects reuse of a single component even under the same ID. Enforce cross-device and historical separation in issuer records. |
| Protocol | [Authenticated envelope](../../pkg/license/envelope_v3.go), [license](../../pkg/license/verifier.go) and [list](../../pkg/license/revocation.go). Review domain, suite and key binding, canonical equality, resource bounds, time checks and policy before accepting state. |
| OpenSSL interoperability | [OpenSSL test](../../pkg/license/testdata/v3/verify.py). On local macOS ARM64, OpenSSL 3.6.3 and 4.0.3 each checked 10 fixed documents, 8 new Go documents and 8 new OpenSSL documents in the reverse direction. Go rejected 24 invalid signatures per run. Python supplies the framing and a subset of canonical claims. No independent composite provider or formal proof was tested. |
| Client rollback | [Two CLI builds](../../scripts/check_v1_interop.py) from the pinned v1.5.0 commit and this checkout. Requires local Git history and tar. Both versions verify the other version’s licenses and lists under explicit policies. Five additional decisions check the v2.0.0 defaults. The 25 checks do not authorize reverting a deployed trust policy. |
| Offline continuity | [Long-term test](../../pkg/license/long_term_drill_test.go). Simulated time covers the original subscription through expiry, separate signing roles, key overlap, stale snapshots, clock recovery and annual cold starts over a separate ten-year device order. Real elapsed time and hardware monotonic storage are outside this test. |

## Local performance

The [measurements and raw samples](performance.md) cover the local Apple M5 only. They exclude I/O and device fingerprint collection. Test credentials are generated in temporary directories or held in memory. Never send production seeds, private keys or customer documents with review materials.
