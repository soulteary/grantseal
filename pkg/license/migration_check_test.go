package license_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/soulteary/grantseal/v2/internal/issuer"
	"github.com/soulteary/grantseal/v2/pkg/license"
)

func TestMigrationAcceptance(t *testing.T) {
	// Start with the historical v2 wire sample. Never re-sign the original.
	history := readInteropPair(t, "ed25519")
	ring := trustedRing(t, history)
	old := history.License.Envelope
	original, err := license.NewVerifier(ring).VerifyDocument(old, history.Now, license.SignaturePolicy{Mode: license.LegacyOnly})
	requirePQ(t, err)
	const nextID = "replacement"
	key, pub, err := issuer.GenerateKeyFiles(license.AlgorithmHybrid, nextID, t.TempDir(), false)
	requirePQ(t, err)
	encoded, err := os.ReadFile(pub)
	requirePQ(t, err)
	requirePQ(t, ring.AddEncodedKey(license.KeyEntry{KeyID: nextID, Enabled: true}, string(encoded)))
	signer, err := issuer.LoadDocumentSigner(license.AlgorithmHybrid, nextID, key)
	requirePQ(t, err)
	next := *original.Payload
	next.KeyID = nextID
	data, err := signer.SignLicense(&next)
	requirePQ(t, err)
	strict := license.SignaturePolicy{Mode: license.RequireHybrid}
	current := func(now time.Time, revoked string) license.RevocationProvider {
		t.Helper()
		raw, err := signer.SignRevocations(issuer.RevocationListOptions{
			ListID: "orders", Sequence: 8, IssuedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), RevokedIDs: []string{revoked},
		})
		requirePQ(t, err)
		rp, err := license.LoadRevocationListWithSignaturePolicy(ring, raw, now, license.RevocationPolicy{}.WithList("orders", 8), strict)
		requirePQ(t, err)
		return rp
	}
	policy := license.WithSignaturePolicy(strict)
	pin := license.WithRequiredRevocation("orders", 8)
	clock := &license.FixedClock{T: history.Now}
	opts := []license.Option{policy, license.WithClock(clock), license.WithRevocation(current(history.Now, "other")), pin}
	state, err := license.NewRollbackStore(filepath.Join(t.TempDir(), "last-seen"), []byte("test-only"), 0)
	requirePQ(t, err)
	m := license.NewManager(ring, append(opts, license.WithRollbackStore(state))...)
	ctx := license.ValidationContext{ProductID: history.ProductID}
	report, err := m.CheckMigration(old, data, ctx)
	requirePQ(t, err)
	if report.LicenseID != history.LicenseID || report.SourceKeyID != history.KeyID || report.KeyID != nextID ||
		report.Algorithm != license.AlgorithmHybrid || report.Revocation.Sequence != 8 || !report.CheckedAt.Equal(history.Now) {
		t.Fatal(report)
	}
	if _, ok := m.CachedResult(); ok {
		t.Fatal("acceptance populated authorization cache")
	}
	reject := func(mgr *license.Manager, source, target []byte, c license.ValidationContext, want error) {
		t.Helper()
		got, err := mgr.CheckMigration(source, target, c)
		if !errors.Is(err, want) || got != (license.MigrationReport{}) {
			t.Fatalf("expected %v and empty report, got %v, %+v", want, err, got)
		}
	}
	reject(license.NewManager(ring, pin), old, data, ctx, license.ErrSignaturePolicy)
	reject(license.NewManager(ring, policy), old, data, ctx, license.ErrRevocationRequired)
	reject(license.NewManager(ring, pin, policy, license.WithClock(unavailablePQClock{})), old, data, ctx, license.ErrClockRollback)
	reject(m, old, data, license.ValidationContext{}, license.ErrProductRequired)
	reject(m, old, data, license.ValidationContext{ProductID: "other"}, license.ErrProductMismatch)
	reject(m, nil, data, ctx, license.ErrMalformed)
	reject(m, old, old, ctx, license.ErrSignaturePolicy)
	retired := license.WithSignaturePolicy(license.SignaturePolicy{Mode: license.RequireHybrid, RetireAt: map[license.Algorithm]time.Time{license.AlgorithmEd25519: history.Now}})
	reject(license.NewManager(ring, pin, retired, license.WithClock(clock)), old, data, ctx, license.ErrSignaturePolicy)
	for _, alter := range []func(*license.Payload){
		func(p *license.Payload) { p.ExpiresAt = ptr(p.ExpiresAt.Add(time.Hour)) },
		func(p *license.Payload) { p.Limits = map[string]int64{"max_seats": 99} },
		func(p *license.Payload) { p.Features = []string{"export_pdf"} },
		func(p *license.Payload) { p.LicenseID = "another-order" },
		func(p *license.Payload) { p.Metadata = nil },
	} {
		changed := next
		alter(&changed)
		signed, err := signer.SignLicense(&changed)
		requirePQ(t, err)
		reject(m, old, signed, ctx, license.ErrMigrationDenied)
	}
	if saved, err := state.Load(); err != nil || saved != nil {
		t.Fatal("migration created rollback state", err)
	}
	// A check following a real authorization must leave both the prior
	// successful cache entry and the time high-water mark unchanged.
	if _, err := m.Validate(data, ctx); err != nil {
		t.Fatal(err)
	}
	clock.T = history.Now.Add(time.Minute)
	_, err = m.CheckMigration(old, data, ctx)
	requirePQ(t, err)
	ctx.Revocation = current(history.Now, history.LicenseID)
	reject(m, old, data, ctx, license.ErrRevoked)
	if saved, err := state.Load(); err != nil || saved == nil || !saved.LastTrustedTime.Equal(history.Now) {
		t.Fatal("migration changed rollback state", err)
	}
	if cached, ok := m.CachedResult(); !ok || !cached.CheckedAt().Equal(history.Now) {
		t.Fatal("migration changed the authorization cache")
	}
	ctx.ClockSkew = 24 * time.Hour
	clock.T = original.Payload.IssuedAt.Add(-time.Second)
	ctx.Revocation = current(clock.T, "other")
	reject(m, old, data, ctx, license.ErrNotYetValid)
	clock.T = *original.Payload.ExpiresAt
	ctx.Revocation = current(clock.T, "other")
	reject(m, old, data, ctx, license.ErrExpired)
}
