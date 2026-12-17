package license

import "time"

// WithRequiredRevocation requires a verified schema-2 list on every Validate
// call. The accepted window is [issued_at, expires_at), even when the list
// was loaded for archival use or the license allows clock skew. Supply a
// trusted list ID and positive sequence floor. Also use RevocationPolicy.WithList
// at load time, before any replay state is written. Replace the provider when
// a new list arrives. The floor alone does not persist a high-water mark.
func WithRequiredRevocation(listID string, minSequence uint64) Option {
	p := RevocationPolicy{}.WithList(listID, minSequence)
	return func(m *Manager) { m.requiredList = &p }
}

// Return a cache deadline only for explicit required-list deployments.
// A provider authenticated elsewhere remains subject to this client's policy.
func (m *Manager) checkRevocation(provider RevocationProvider, now time.Time) (RevocationInfo, error) {
	if signed, ok := provider.(*signedRevocation); ok {
		if signed == nil || (signed.legacyV1 && m.policy.MinProtocolVersion > 0) {
			return RevocationInfo{}, denied()
		}
		if err := m.policy.check(signed.algorithm, now); err != nil {
			return RevocationInfo{}, err
		}
	}
	if m.requiredList == nil {
		return RevocationInfo{}, nil
	}
	info, ok := VerifiedRevocationInfo(provider)
	if !ok {
		return RevocationInfo{}, ErrRevocationRequired
	}
	if err := m.requiredList.checkList(info.ListID, info.Sequence); err != nil {
		return RevocationInfo{}, err
	}
	if err := checkRequiredWindow(info.IssuedAt, info.ExpiresAt, now); err != nil {
		return RevocationInfo{}, err
	}
	return info, nil
}

// Use the same boundaries before updating replay state and at every use.
func checkRequiredWindow(start, end, now time.Time) error {
	if now.Before(start) {
		return ErrRevocationFromFuture
	}
	if !now.Before(end) {
		return ErrRevocationExpired
	}
	return nil
}
