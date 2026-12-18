package main

import (
	"fmt"
	"os"
	"time"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

// Keep a separate lock across list comparison, publication and authorization.
// Replacing the checkpoint changes its inode, so locking it directly would
// let a second verifier acquire a different lock. Only initialization creates
// the sidecar. A read-only migration check never creates files.
func (r listRequirement) lock() (*os.File, error) {
	if r.initState {
		// Do not recreate a missing lock for an existing state. The later
		// exclusive write also rejects concurrent initializers.
		if _, err := os.Lstat(r.statePath); !os.IsNotExist(err) {
			return nil, fmt.Errorf("expected a new revocation state file: %w", license.ErrRevocationStateIntegrityFailure)
		}
	}
	lock, err := acquireRevocationLock(r.statePath, r.initState)
	if err != nil {
		return nil, fmt.Errorf("revocation state lock unavailable: %w", license.ErrRevocationStateIntegrityFailure)
	}
	return lock, nil
}

// A checkpoint is the last signed list itself. No signing secret or local
// MAC key is needed. The state directory and the configured sequence floor
// must be protected from rollback independently of the incoming documents.
func (r listRequirement) load(ring *license.KeyRing, keyringPath, path string, policy license.SignaturePolicy, rp license.RevocationPolicy) (license.RevocationProvider, error) {
	keys, err := verifyRevocationKeyRing(ring, keyringPath)
	if err != nil {
		return nil, err
	}
	data, err := readFileBounded(path, "revocation", license.MaxRevocationFileSize)
	if err != nil {
		return nil, fmt.Errorf("verify: %w", err)
	}
	now := timeNow()
	var previous uint64
	if r.statePath != "" && !r.initState {
		// Reuse the SDK's canonical digest and transition rules. Only the
		// saved list can be expired or below a newly raised sequence floor.
		rp.StateStore = license.NewMemRevocationStateStore()
		previous, err = r.restore(path, keys, now, policy, rp)
		if err != nil {
			return nil, fmt.Errorf("cannot authenticate saved revocation state: %w", license.ErrRevocationStateIntegrityFailure)
		}
	}
	provider, err := license.LoadRevocationListWithSignaturePolicy(keys, data, now, rp, policy)
	if err != nil {
		return nil, fmt.Errorf("verify: load revocation: %w", err)
	}
	if r.statePath == "" || r.readOnly {
		return provider, nil
	}
	info, ok := license.VerifiedRevocationInfo(provider)
	if !ok {
		return nil, license.ErrRevocationStateIntegrityFailure
	}
	// Advance a verified list even if it revokes this particular license.
	// Retries with the same signed payload leave the checkpoint untouched.
	if info.Sequence > previous {
		if err := writeFileNoClobber(r.statePath, data, 0o600, !r.initState); err != nil {
			return nil, fmt.Errorf("cannot persist revocation state: %w", license.ErrRevocationStateIntegrityFailure)
		}
	}
	return provider, nil
}

func (r listRequirement) restore(incoming string, keys *license.KeyRing, now time.Time, policy license.SignaturePolicy, rp license.RevocationPolicy) (uint64, error) {
	info, err := os.Lstat(r.statePath)
	if err != nil || !info.Mode().IsRegular() {
		return 0, license.ErrRevocationStateIntegrityFailure
	}
	input, err := os.Stat(incoming)
	if err != nil || os.SameFile(input, info) {
		return 0, license.ErrRevocationStateIntegrityFailure
	}
	raw, err := readFileBounded(r.statePath, "revocation state", license.MaxRevocationFileSize)
	if err != nil {
		return 0, err
	}
	prior, err := license.LoadRevocationListWithSignaturePolicy(keys, raw, now, rp.WithList(r.id, 1).WithoutFreshness(), policy)
	if err != nil {
		return 0, err
	}
	saved, ok := license.VerifiedRevocationInfo(prior)
	if !ok {
		return 0, license.ErrRevocationStateIntegrityFailure
	}
	return saved.Sequence, nil
}
