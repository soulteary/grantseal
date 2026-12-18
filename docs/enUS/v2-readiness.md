# Grantseal v2.0.0 release candidate review

[中文](../zhCN/v2-readiness.md) · [Protocol v3](protocol-v3.md) · [Upgrade steps](migration.md) · [Compatibility](compatibility.md)

This is the development branch for software v2.0.0. The latest published version when this work began was v1.5.0. No external cryptographic reviewer has signed off. This record distinguishes implementation evidence from that outstanding review.

## Default and compatibility decisions

The module path is `github.com/soulteary/grantseal/v2`. Update both imports and the module requirement when adopting this major version. Existing v1 installations keep their v1 defaults. To rehearse in a separate test application before a tag is available, use a local module replacement pointing at a checkout of this branch. Remove it before distributing the application.

```sh
# Run in a new test module next to a grantseal checkout.
go mod init example.org/grantseal-check
go mod edit -require=github.com/soulteary/grantseal/v2@v2.0.0
go mod edit -replace=github.com/soulteary/grantseal/v2=../grantseal
go list github.com/soulteary/grantseal/v2/pkg/license
```

- Signing defaults to ML-DSA-65. Verification requires post-quantum signatures for both licenses and signed revocation lists. Use an allowlist to restrict the verifier to ML-DSA-65 alone. Hybrid verification requires both components.
- Use `-policy legacy-only` for a legacy client or `-policy legacy-compatible` during an approved overlap. A legacy issuer must select `-algorithm ed25519`. Neither configured keys nor license contents relax the policy.
- `VerifyFile`, `NewManager`, `LoadRevocationList` and `LoadRevocationListWithPolicy` enforce the new default. For an overlap use `VerifyFileWithPolicy`, `WithSignaturePolicy` and `LoadRevocationListWithSignaturePolicy`. The low-level `Verifier.Verify(*Envelope, ...)` handles only the frozen v2 type. It does not validate entitlements. Use `Manager.Validate` for authorization.
- Rehearse deployment in [the documented order](migration.md). Ensure the target key's issuance window covers the original signed time. Preserve the entire revocation set and a separately trusted sequence floor across any software rollback. Do not lower a floor, reinitialize missing state or enable legacy mode as an automatic recovery step.

## Cryptographic implementation review

The code under review is the [verification and benchmark revision](https://github.com/soulteary/grantseal/commit/8fdd88c1ba6526d3bf01285890d08f0069d14031). Compare the final release commit against this revision before signing off. The following checks are reproducible by a reviewer with Go 1.27.5 and Python 3. Use an OpenSSL build with ML-DSA and context-string support for the last command.

```sh
go test -count=1 ./internal/suite -run '^TestRFC(8032|10073AppendixE)$'
go test -count=1 ./pkg/license -run '^Test(PostQuantumInteropVectors|V2ModuleDefaults|HybridRotationReplacesBothComponents|EnvelopeV3StrictGrammar)$'
go test -race -count=3 ./pkg/license -run '^TestLongTermOfflineDrill$'
go test -count=1 ./cmd/license-tool -run '^Test(OfflineMigrationDrill|CLIDefaultSuite|CLILegacyRequiresExplicitSelection)$'
python3 -B scripts/check_v1_interop.py
python3 -B pkg/license/testdata/v3/verify.py --live
```

| Review area | Evidence and scope |
| --- | --- |
| Primitives | [Go suite adapter](../../internal/suite/), [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204), [RFC 8032 §7.1](https://www.rfc-editor.org/rfc/rfc8032.html#section-7.1) and [RFC 10073 Appendix E](https://www.rfc-editor.org/rfc/rfc10073.html#appendix-E). Check parameter sizes, empty contexts for standalone ML-DSA and failure when a primitive is unavailable. |
| Composite | [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html) §§2–4, 6 and 9.3. Verify the label, context, message representative, component order and independent generation. [Key registration](../../pkg/license/verification_key.go) rejects reuse of a single component even under the same ID. Enforce cross-device and historical separation in issuer records. |
| Protocol | [Authenticated envelope](../../pkg/license/envelope_v3.go), [license](../../pkg/license/verifier.go) and [list](../../pkg/license/revocation.go). Review domain, suite and key binding, canonical equality, resource bounds, time checks and policy before accepting state. |
| Independent primitives | [OpenSSL test](../../pkg/license/testdata/v3/verify.py). On local macOS ARM64, OpenSSL 3.6.3 and 4.0.3 each checked 10 fixed documents, 8 new Go documents and 8 new OpenSSL documents in the reverse direction. Go rejected 24 invalid signatures per run. Python supplies the framing and a subset of canonical claims. No independent composite provider or formal proof was tested. |
| Client rollback | [Two CLI builds](../../scripts/check_v1_interop.py) from the pinned v1.5.0 commit and this checkout. Requires local Git history and tar. Both versions verify the other version’s licenses and lists under explicit policies. Five additional decisions check the candidate defaults. The 25 checks do not authorize reverting a deployed trust policy. |
| Offline continuity | [Long-term test](../../pkg/license/long_term_drill_test.go). Simulated time covers the original subscription through expiry, separate signing roles, key overlap, stale snapshots, clock recovery and annual cold starts over a separate ten-year device order. Real elapsed time and hardware monotonic storage are outside this test. |

**Pending external review.** Record the reviewer's identity and independence, exact commit and toolchain, scope, vector provenance, test output, findings, remediation commits and retest outcome. Recheck any changes to key handling, verification and state after the review. No certification or third-party endorsement is claimed.

## Local performance

The [measurements and raw samples](performance.md) cover the local Apple M5 only. They exclude I/O and device fingerprint collection. Test credentials are generated in temporary directories or held in memory. Never send production seeds, private keys or customer documents with review materials.
