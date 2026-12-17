# Offline client policy

[中文](../zhCN/offline-policy.md) · [Compatibility](compatibility.md) · [Migration](migration.md) · [Security](SECURITY.md)

These opt-in controls target v1.5.0. Install the verifier first. The v1.4.x CLI cannot use the new flags.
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
An unreadable or invalid file stops the command. A malformed policy returns exit 2 with
`LICENSE_SIGNATURE_POLICY`. A document denied under a valid policy returns exit 1.
Only `verify` enforces runtime authorization. See the [tested commands](migration.md).

## Require the right list

For `verify` combine `-revocation next.rev`, `-revocation-list-id orders` and `-min-revocation-sequence 4`.
The two constraints are optional together for `verify` and mandatory for `migrate-check`.
An ID must match exactly, with no leading or trailing space. The minimum is a positive decimal uint64.
A separate `-revocation-keyring` restricts the list signer. Preserve all revoked IDs when rotating keys.

1. Parse trusted settings with `license.ParseSignaturePolicyJSON`. Stop on errors.
2. Use `RevocationPolicy.WithList("orders", 4)` with `LoadRevocationListWithSignaturePolicy`.
   This checks the signed schema-2 identity and sequence before updating replay state.
   With freshness enabled, the list must satisfy `issued_at <= now < expires_at`, including on first install.
   Leave freshness enabled for production. `VerifiedRevocationInfo` returns a snapshot of authenticated metadata.
3. Configure `NewManager` with `WithSignaturePolicy`, `WithRevocation` and `WithRequiredRevocation("orders", 4)`.
   Each `Validate` or `CheckMigration` enforces the same exact time window with no skew or grace,
   even for a perpetual license or an archived provider. A missing, legacy or custom provider cannot satisfy this requirement.
   Rebuild the provider and manager after updating keys, policy or the list.
4. Use `CheckMigration` during rollout to compare signed terms. Then run `Validate` for every authorization.
   The [Go integration test](../../pkg/license/offline_policy_test.go) exercises this flow with a revoked order.

## Plan for disconnected devices

If a device accepts sequence 9, a fixed floor of 4 still permits sequence 8 on the next CLI invocation.
The CLI does not save the highest sequence. Raise the floor in protected configuration as part of deployment.
In Go also set `RevocationPolicy.StateStore` to remember the highest accepted sequence and digest per ID.
Use a single writer for file-backed state. Preserve it across updates and prevent restoration of older copies.
A loader configured with a store can advance it even when a later license check fails. The device check itself never writes it.

Schedule a refresh before list expiry, including time for missed maintenance visits. A device without a current list
must stop granting access under this policy. Recover with a valid newer package. Keep the trusted clock,
list and policy protected. No offline verifier learns about a newly revoked order before receiving the update.
