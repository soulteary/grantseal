# Migrate existing licenses

[中文](../zhCN/migration.md) · [Signature choices](post-quantum.md) · [Rollout matrix](compatibility.md) · [Key management](key-management.md)

## Authorize the order first

`migrate` re-signs an **active Ed25519 v2** order into an explicitly selected v3 suite. It preserves `license_id`, serial, customer, product, edition, features, limits, device bindings, original issuance, activation, expiry, grace, version coverage and metadata. Only `key_id` changes in the signed business payload. Migration neither renews the term nor grants extra rights. Legacy clients may still accept the original while its terms, trust settings and revocation state permit it.

On the trusted issuer, obtain a **current, independently approved** business record. Store the following four fields in `ledger.json` in the protected issuer environment. Replace the placeholders with approved values. Confirm the source and list signers are still trusted.
`migrate` uses the individual public keys supplied by the issuer and does not consult device keyrings or retirement settings.

```json
{
  "approved": true,
  "license_id": "lic_original",
  "payload_sha256": "<64 lowercase hex characters>",
  "revocation_sha256": "<64 lowercase hex characters>"
}
```

- Compute `payload_sha256` over the original canonical **payload bytes** from the issuer's approved record, including its original key ID. In Go use `license.CanonicalBytes` and `sha256.Sum256`. Do not hash the full license, the Base64 text or pretty-printed inspection output.
- Compute `revocation_sha256` over the exact bytes of the issuer's current signed revocation **file**, including whitespace. Reapprove when the list changes. Reject a missing, stale or disputed issuer record.
- This JSON has no embedded authentication. Protect its origin, freshness, access and audit trail outside Grantseal. Never derive approval solely from customer-supplied files. If a legacy key may be compromised, suspend automated migration and reconcile purchases and revocations independently.

## Rehearse and re-sign

This example assumes a disposable test issuer with `old.lic`, trusted `old-public.key` for `k1`, approved `ledger.json` and `current.rev` signed by `k1`. It uses product `app`, version `1.4.0` and the existing business device ID `opaque:acme:device-1`. For a separate list key pass both `-revocation-key-id` and `-revocation-pubkey` to each migration. Generate the target key once per rotation. The dry run itself needs no target private key.

The test list `orders` at sequence 3 revokes only `other-id`. Carry the full set forward to sequence 4.
This example shares one disposable test key between license and list issuance. In production use separate signers and `-revocation-keyring`.
The last three commands check the device, initialize its state once and demonstrate routine verification.
Keep the private keys and ledger on the issuer. Run this rehearsal in a disposable checkout.
In production give `orders.state` and `orders.state.lock` a protected local directory separate from the incoming
`next.rev`. After initialization pass `-revocation-state` on every verification. On a provisioned device, skip `-init-revocation-state` and add `-revocation-state orders.state` to `migrate-check` for a read-only comparison.
If the checkpoint still uses Ed25519, [rotate the list signer](offline-policy.md) before enforcing the target policy.

```bash
go run ./cmd/license-tool keygen -algorithm hybrid -key-id next -out-dir ./_keys
go run ./cmd/license-tool migrate -license old.lic -source-key-id k1 -pubkey old-public.key \
  -product app -approval ledger.json -revocation current.rev -algorithm hybrid -key-id next -dry-run -json
go run ./cmd/license-tool migrate -license old.lic -source-key-id k1 -pubkey old-public.key \
  -product app -approval ledger.json -revocation current.rev -algorithm hybrid -key-id next \
  -key ./_keys/next-private.key -out new.lic -json
go run ./cmd/license-tool diff -policy legacy-compatible -old old.lic -new new.lic \
  -pubkey old-public.key -new-pubkey ./_keys/next-public.key -json
go run ./cmd/license-tool revoke-list -algorithm hybrid -key-id next -key ./_keys/next-private.key \
  -list-id orders -sequence 4 -ttl 24h -ids other-id -out next.rev
go run ./cmd/license-tool migrate-check -old old.lic -new new.lic -policy-file examples/hybrid-policy.json \
  -pubkey k1=old-public.key -pubkey next=./_keys/next-public.key \
  -revocation next.rev -revocation-list-id orders -min-revocation-sequence 4 \
  -product app -version 1.4.0 -device opaque:acme:device-1 -json
go run ./cmd/license-tool verify -license new.lic -policy-file examples/hybrid-policy.json \
  -pubkey next=./_keys/next-public.key -revocation next.rev -revocation-list-id orders \
  -min-revocation-sequence 4 -init-revocation-state orders.state \
  -product app -version 1.4.0 -device opaque:acme:device-1 -json
go run ./cmd/license-tool verify -license new.lic -policy-file examples/hybrid-policy.json \
  -pubkey next=./_keys/next-public.key -revocation next.rev -revocation-list-id orders \
  -min-revocation-sequence 4 -revocation-state orders.state \
  -product app -version 1.4.0 -device opaque:acme:device-1 -json
```

A dry run verifies signatures, product, approval, revocation, time and output size without accessing the target signing key or writing a license. It cannot validate the target key or filesystem. Check the outcome before signing. A missing approval, mismatched digests, revoked ID, future activation, expiration **including grace**, invalid list or incompatible source blocks migration. The output path must be new. `renew` is a separate same-suite subscription operation.

## Device acceptance

`migrate-check` requires explicitly bound old and new key IDs. Use `-keyring` to include issuance windows and revocation flags.
The target policy defaults to `require-post-quantum` and also accepts `require-hybrid`. The v2 document supplies historical evidence only.
If Ed25519 has a configured retirement time, check the migration before that cutoff. The new key's issuance window must cover the original `issued_at`.

The target `key_id` must differ from the original. All other signed claims must remain identical. Both signatures must verify. The replacement and current list must pass the target policy.
Use the real device, product and running version. Acceptance rejects future activation, expiry and grace.
`status=ready` reports success without private keys, full claims or device fingerprints.
This unsigned report grants no rights. The check leaves the cache and persistent rollback state unchanged.
Run `Validate` or `verify` for actual use and maintain [the list and local state](offline-policy.md).

## Move an offline fleet

1. Inventory client versions, update authority, installed public keys, list sequence, time source, order IDs and maintenance windows. Upgrade the verifier and authenticated updater before shipping v3 files.
2. Pilot with a limited set of devices. Verify the new public key through an independent channel. Track acceptance by device, including units offline for months.
3. Distribute the new license, current signed list and client policy in an authenticated, versioned update. Preserve replay state. Keep a recovery package satisfying the same minimum policy. On failure stop rollout and restore a known-good compatible package without re-enabling a retired algorithm.
4. Retire legacy trust only when devices have acknowledged replacement. Isolate or replace devices that cannot update. `migrate` alone cannot disable historical files. Revoking a preserved license ID also revokes its replacement.

## Rehearse recovery locally

Run both tests from the Grantseal v2.0.0 source tree. They use test-only records and
temporary state. The SDK test advances an injected clock across years without
changing the host clock. No production credentials or device are needed.

```bash
go test -count=1 -v ./cmd/license-tool -run '^TestOfflineMigrationDrill$'
go test -count=1 -v ./pkg/license -run '^TestLongTermOfflineDrill$'
```

The CLI test exercises issuer approval, a separate list signer and checkpoint
updates. The SDK test models a missed visit, [key rotation](key-management.md),
cold restarts and a decade of maintenance on a separate device-bound order.
An expired list blocks access. A clock correction must preserve device binding,
expiry and all revocations.

For a snapshot restore, record the latest accepted sequence **outside the
restorable volume** through a trusted channel. In the rehearsal, a restored
list at sequence 10 must fail once the trusted floor is 11, even if its
signature and dates still pass. Load the current list with that floor, rebuild
the manager and verify both a valid and a revoked order. If the clock, trust
settings or floor cannot be independently established, stop and reconcile
with the issuer. A local signature alone cannot detect a full snapshot restore.
