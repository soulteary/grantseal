# Offline client policy

[中文](../zhCN/offline-policy.md) · [Compatibility](compatibility.md) · [Migration](migration.md) · [Security](SECURITY.md)

The v2.0.0 candidate defaults to `require-post-quantum` when both `-policy` and `-policy-file` are omitted.
This default covers signature suites only. To require revocation checks,
set the list constraints separately. The optional controls below are available
from v1.5.0. Upgrade the verifier first. The v1.4.x CLI cannot use the new flags.
Ship the policy, public keys, expected list ID and sequence floor in an authenticated, rollback-protected
software or configuration update. Grantseal does not sign or authenticate this configuration.
Keep it separate from customer-supplied licenses. An operator who can replace trusted settings can change the result.

## Choose accepted signatures

```json
{
  "mode": "require-post-quantum",
  "min_protocol_version": 3,
  "allowed_algorithms": ["ml-dsa-65", "hybrid"],
  "retire_at": {"ed25519": "2030-01-01T00:00:00Z"}
}
```

This client accepts ML-DSA-65 or the hybrid suite for both v3 licenses and v3 lists.
The example date is a deployment choice. It also limits when an old Ed25519 file may serve as evidence
during a migration check. To require both signature components, use the [hybrid-only policy](../../examples/hybrid-policy.json).

| Field | Rule |
| --- | --- |
| `mode` | Required. Use `legacy-only`, `legacy-compatible`, `require-post-quantum` or `require-hybrid`. |
| `min_protocol_version` | Optional integer 2 or 3. A lower floor never relaxes the mode. |
| `allowed_algorithms` | Omit to keep every eligible suite. Otherwise provide a nonempty list of unique eligible names from `ed25519`, `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` and `hybrid`. |
| `retire_at` | Optional object mapping suite names to RFC 3339 timestamps with a zone and up to nine fractional digits. At or after the trusted verification instant specified, reject that suite. Each suite has its own deadline. |

Use exactly one JSON object up to 16 KiB including whitespace. Unknown or duplicate keys, case variants,
nulls and contradictory settings are rejected. An omitted JSON allowlist is different from a Go empty
slice, which denies every suite. A retirement date for `ed25519` applies only to standalone Ed25519.
Set a separate `hybrid` deadline to retire the composite.

`verify`, `inspect`, `diff`, `renew` and `migrate-check` accept one `-policy-file` or one `-policy`.
`migrate-check` accepts only `require-post-quantum` or `require-hybrid` as its target mode.
An unreadable or invalid file stops the command. A malformed policy returns exit 2 with
`LICENSE_SIGNATURE_POLICY`. A document denied under a valid policy returns exit 1.
Only `verify` enforces runtime authorization. See the [tested commands](migration.md).

## Require the right list

For `verify` combine `-revocation next.rev`, `-revocation-list-id orders` and `-min-revocation-sequence 4`.
The two constraints are optional together for `verify` and mandatory for `migrate-check`.
An ID must match exactly, with no leading or trailing space. The minimum is a positive decimal uint64.
A separate `-revocation-keyring` restricts the list signer. Preserve all revoked IDs when rotating keys.

1. Parse trusted settings with `license.ParseSignaturePolicyJSON`. Stop on errors.
2. Use `license.RevocationPolicy{}.WithList("orders", 4)` with `LoadRevocationListWithSignaturePolicy`.
   This checks the signed schema-2 identity and sequence before updating replay state.
   With freshness enabled, the list must satisfy `issued_at <= now < expires_at`, including on first install.
   Leave freshness enabled for production. `VerifiedRevocationInfo` returns a snapshot of authenticated metadata.
3. Configure `NewManager` with `WithSignaturePolicy`, `WithRevocation` and `WithRequiredRevocation("orders", 4)`.
   Each `Validate` or `CheckMigration` enforces the exact list validity window with no skew or grace,
   even for a perpetual license or an archived provider. A missing list, a schema-1 list or a custom provider cannot satisfy this requirement.
   A schema-2 list signed with Ed25519 is eligible only if the verifier explicitly permits protocol v2.
   Rebuild the provider and manager after updating keys, policy or the list.
4. Use `CheckMigration` during rollout to compare signed terms. Then run `Validate` for every authorization.
   The [Go integration test](../../pkg/license/offline_policy_test.go) exercises this flow with a revoked order.

## Keep a signed checkpoint between CLI runs

A fixed minimum of 4 permits sequence 8 even after the device has seen sequence 9.
To detect that replay, give each trusted list its own protected local path and use the
[complete migration example](migration.md). Both flags below require the signed input,
list ID and minimum sequence. Choose one flag per invocation.

| Operation | Effect |
| --- | --- |
| `verify -init-revocation-state orders.state` | Run once during provisioning. Create a new checkpoint only from a valid current list. Never overwrite existing state. |
| `verify -revocation-state orders.state` | Require the previous signed list. Reject lower sequences and same-sequence changes to the canonical payload. Save only a newer signed list. |
| `migrate-check -revocation-state orders.state` | Compare against existing state without creating or updating it. Run `verify` afterward. |

Without a state flag the CLI remains stateless. A checkpoint contains the original signed list,
including the revoked IDs. Keep it separate from incoming files. At startup the CLI verifies the
saved signature and list ID against the current policy and keys. An expired checkpoint or one below
a newly raised floor can still establish history. The incoming list must always be fresh and meet
the current floor. Once authenticated, a newer list advances the checkpoint even when it revokes
the license under review. Reusing the same canonical payload leaves the saved file unchanged.

Keep the empty `orders.state.lock` sibling in place. Cooperating CLI processes use it to guard the
entire check on a trusted local filesystem. Contention fails immediately. Retry when the other
process exits. A missing, invalid or inaccessible checkpoint or lock also returns
`LICENSE_REVOCATION_STATE_INTEGRITY_FAILURE`. A failed initialization may leave an empty lock.
Never delete state to retry. Use local storage with protected directory permissions or Windows ACLs.
Do not rely on these locks for shared network storage. Unsupported lock platforms reject this option.

For a planned move from Ed25519 to v3, keep both list signers in `-revocation-keyring` during the approved overlap.
Run `verify` with `-revocation-state orders.state` and an approved transition policy that permits both signatures.
For example, use `-policy legacy-compatible` if no further restrictions apply. Otherwise supply the approved
`-policy-file` with its allowlist and retirement dates. Provide a new v3 list with the same ID, a higher
sequence and all outstanding revocations.
Confirm that the checkpoint has advanced before retiring the old signer and enforcing the target policy.
`migrate-check` only reads the checkpoint.

If a key was compromised, or the saved list cannot be authenticated, stop and
reconcile the latest sequence independently. Provision a fresh path and a new signed list with a higher
trusted floor. Never restore trust in a compromised key for recovery. Protect against restoring older
disk images separately. Signatures alone cannot show that a signed file is the most recent one.

## Plan for disconnected devices

Run the [public device checks](CONTRIBUTING.md) on each target architecture.
In Go set `RevocationPolicy.StateStore` to remember the highest accepted sequence and digest per ID.
The SDK file store has a different format from a CLI checkpoint. Never share their paths.
Use a single writer for file-backed state. Preserve it across updates and prevent restoration of older copies.
A loader configured with a store can advance it even when a later license check fails. The device check itself never writes it.

Schedule a refresh before list expiry, including time for missed maintenance visits. A device without a current list
must stop granting access under this policy. Recover with a valid newer package. Keep the trusted clock,
list and policy protected. No offline verifier learns about a newly revoked order before receiving the update.
