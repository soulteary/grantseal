# Manage issuer keys and client trust

[中文](../zhCN/key-management.md) · [Algorithm selection](post-quantum.md) · [Migration](migration.md) · [Compatibility](compatibility.md)

## Generate, protect and distribute

1. Generate keys on a controlled issuer host with `license-tool keygen -algorithm ml-dsa-65 -key-id pq1 -out-dir ./_keys` or another approved suite. Allocate a fresh `key_id` per key and purpose. V3 IDs contain 1–128 ASCII letters, digits, underscores, hyphens or dots and start with a letter or digit.
2. Generate both hybrid components together. Keep each exclusive to that composite for its entire life. Never import a deployed Ed25519 key as a component or reuse an ML-DSA component for standalone signing. The keyring rejects replacing only one component, even under the same ID. Track past keys and other installations separately to prevent reuse.
3. Treat seed files and backups as signing keys. Files are encoded, **not encrypted**. Apply least privilege, encrypted backup and restore tests. The CLI reads files. An HSM or isolated signer requires its own integration. Keep raw private material out of source control, logs, support bundles, images and clients.
4. Ship only public keys inside an authenticated application or trust update. Verify the new key and policy independently of the license. V2 Ed25519 public keys use untagged padded Base64URL. V3 uses `grantseal-public-v3:<wire algorithm>:<padded Base64URL>`. Import the entire text into `KeyRing.AddEncodedKey`.

## Pin a transition deadline

This snippet uses `time` and `github.com/soulteary/grantseal/v2/pkg/license`. Pass the tagged ML-DSA-65 public key and a nonzero, approved UTC cutoff. Only `pq1` is installed below. During a planned overlap add the independently trusted old Ed25519 public key under its own ID before constructing the manager. Policy alone grants no trust to a key.

```go
func newClient(pub string, retireEd time.Time) (*license.Manager, error) {
    ring := license.NewKeyRing()
    if err := ring.AddEncodedKey(license.KeyEntry{KeyID: "pq1", Enabled: true}, pub); err != nil {
        return nil, err
    }
    policy := license.SignaturePolicy{
        Mode: license.LegacyCompatible,
        AllowedAlgorithms: []license.Algorithm{license.AlgorithmEd25519, license.AlgorithmMLDSA65},
        RetireAt: map[license.Algorithm]time.Time{license.AlgorithmEd25519: retireEd},
    }
    return license.NewManager(ring, license.WithSignaturePolicy(policy)), nil
}
```

- A key's `NotBefore` and `NotAfter` constrain **signed issuance time** for both license formats and for v3 revocation lists. V2 revocation lists retain their historical check at **verification time**. A migrated license preserves the original issuance time.
- `RetireAt` rejects a suite **at and after** the cutoff according to trusted verification time. It applies even to older and perpetual licenses. A compromised or disabled key must be marked revoked or disabled in every relevant ring. To replace a policy, construct a new manager and reload lists.
- Build a separate revocation ring when appropriate. Call `license.LoadRevocationListWithSignaturePolicy(ring, data, now, revocationPolicy, signaturePolicy)` with the intended suite policy, fresh trusted time and persistent replay state. Check the error before installing the provider. A custom `RevocationProvider` is a trusted dependency. The manager cannot confirm how that provider authenticated its input. Refresh at expiry and on key or policy changes.
- Preserve the highest sequence per `list_id` during upgrades. A new list with changed content requires a higher sequence. A license alone cannot carry news of a key compromise to an offline device.

## Rotate offline signers

1. Deliver the successor public keys for licensing and revocation through a trusted update.
   Give each a new ID. Allow a planned overlap and confirm each signed issuance
   time fits the intended window, including preserved timestamps during migration.
2. Under the successor revocation key, sign a fresh list with the same list ID, a
   higher sequence and all outstanding revoked IDs. While both signers are
   trusted, verify the incoming list and advance the [checkpoint](offline-policy.md).
3. Confirm that the device can restart with the current policy and latest list.
   Stop new issuance under the old key. Keep its public key for valid earlier
   orders until all affected devices have accepted replacements. A closed
   issuance window alone does not revoke previously issued licenses.
4. After cutover, keep recovery software compatible with the current public keys,
   retirement dates and minimum sequence. Rehearse [snapshot recovery](migration.md)
   without relaxing any of these settings.

## Respond to compromise

Stop signing and migration, freeze the affected approval records for review, identify impacted IDs and distribute an authenticated trust update. Replace the entire hybrid pair if either component is compromised. Reissue only independently approved orders, confirm device uptake, then retire and destroy replaced secrets under the retention policy. Retain public keys for audited historical verification separately from live trust.
