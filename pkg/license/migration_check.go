package license

import (
	"bytes"
	"time"
)

// MigrationReport describes an authenticated v2 to v3 replacement. It contains
// public identifiers only. The report itself is unsigned and grants no rights.
type MigrationReport struct {
	LicenseID   string `json:"license_id"`
	SourceKeyID string `json:"source_key_id"`
	Metadata
	Revocation RevocationInfo `json:"revocation"`
	CheckedAt  time.Time      `json:"checked_at"`
}

// CheckMigration checks a completed reissue on a device, without signing,
// advancing rollback state or changing the validation cache. It needs both
// trusted public keys, RequirePostQuantum or RequireHybrid, and a signed
// list bound with WithRequiredRevocation. The v2 input is evidence solely
// for comparing terms. The issuer must still authorize every reissue, and
// the application must call Validate before granting access.
func (m *Manager) CheckMigration(original, replacement []byte, ctx ValidationContext) (MigrationReport, error) {
	if m.policy.Mode != RequirePostQuantum && m.policy.Mode != RequireHybrid {
		return MigrationReport{}, denied()
	}
	if m.requiredList == nil {
		return MigrationReport{}, ErrRevocationRequired
	}
	if ctx.ProductID == "" {
		return MigrationReport{}, ErrProductRequired
	}
	now, err := m.clock.Now()
	if err != nil || now.IsZero() {
		return MigrationReport{}, ErrClockRollback
	}
	now = now.UTC()
	old, err := m.verifier.VerifyDocument(original, now, SignaturePolicy{Mode: LegacyOnly, RetireAt: m.policy.RetireAt})
	if err != nil {
		return MigrationReport{}, err
	}
	next, err := m.verifier.VerifyDocument(replacement, now, m.policy)
	if err != nil {
		return MigrationReport{}, err
	}
	// Reconstruct the only permissible change from the authenticated original.
	// Compare canonical bytes so new business fields are covered automatically.
	want := *old.Payload
	want.KeyID = next.KeyID
	canonical, err := CanonicalBytes(&want)
	if err != nil || old.KeyID == next.KeyID || !bytes.Equal(canonical, next.Canonical) {
		return MigrationReport{}, ErrMigrationDenied
	}
	if ctx.Revocation == nil {
		ctx.Revocation = m.revocation
	}
	list, err := m.checkRevocation(ctx.Revocation, now)
	if err != nil {
		return MigrationReport{}, err
	}
	// Acceptance, like reissuance, requires currently active terms. No grace
	// period or operator-supplied skew can extend a migration window.
	p := next.Payload
	if p.IssuedAt.After(now) || (p.NotBefore != nil && p.NotBefore.After(now)) {
		return MigrationReport{}, ErrNotYetValid
	}
	if p.ExpiresAt != nil && !now.Before(*p.ExpiresAt) {
		return MigrationReport{}, ErrExpired
	}
	ctx.ClockSkew = time.Nanosecond
	if result := validate(p, now, next.KeyID, ctx, m.editionFeatures); !result.Valid() {
		return MigrationReport{}, newError(result.Code(), "migration validation failed", nil)
	}
	info, err := DocumentInfo(replacement)
	if err != nil {
		return MigrationReport{}, err
	}
	return MigrationReport{LicenseID: p.LicenseID, SourceKeyID: old.KeyID, Metadata: info, Revocation: list, CheckedAt: now}, nil
}
