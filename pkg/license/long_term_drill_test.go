package license_test

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/soulteary/grantseal/v2/internal/issuer"
	"github.com/soulteary/grantseal/v2/pkg/license"
)

// Every boot discards in-memory decisions and reopens both persistent stores.
// The sequence floor is provisioned separately from the restorable data volume.
// The local MAC keys here are test-only, distinct from all issuer keys.
func bootDrill(t *testing.T, dir string, keys, lists *license.KeyRing, now time.Time, raw []byte, floor uint64) (*license.Manager, error) {
	t.Helper()
	state, err := license.NewFileRevocationStateStore(filepath.Join(dir, "lists"), []byte("test-list-state"))
	requirePQ(t, err)
	clock, err := license.NewRollbackStore(filepath.Join(dir, "time"), []byte("test-time-state"), 0)
	requirePQ(t, err)
	policy := license.RevocationPolicy{StateStore: state}.WithList("fleet", floor)
	provider, err := license.LoadRevocationListWithPolicy(lists, raw, now, policy)
	if err != nil {
		return nil, err
	}
	if !provider.IsRevoked("prior-revocation") {
		t.Fatal("lost a previously revoked ID during list publication")
	}
	return license.NewManager(keys, license.WithClock(license.FixedClock{T: now}),
		license.WithClockSkew(time.Nanosecond), license.WithRollbackStore(clock),
		license.WithRevocation(provider), license.WithRequiredRevocation("fleet", floor)), nil
}

func TestLongTermOfflineDrill(t *testing.T) {
	// The paired fixtures model a separately approved replacement. The original
	// v1.3.0 file is evidence only. Never use it to mint the replacement.
	old := readInteropPair(t, "ed25519")
	first := readInteropPair(t, "ml-dsa-65")
	start := time.Date(2029, 1, 1, 0, 0, 0, 0, time.UTC)
	cutover := start.AddDate(1, 0, 0)
	expiry := start.AddDate(10, 0, 0)

	// Issuer side. A different approved device order, with its own ID, spans
	// ten years. The migration does not renew the historical subscription.
	signer := func(id string) *issuer.DocumentSigner {
		t.Helper()
		seed := make([]byte, 32)
		_, err := rand.Read(seed)
		requirePQ(t, err)
		s, err := issuer.NewDocumentSigner(license.AlgorithmMLDSA65, id, seed)
		requirePQ(t, err)
		return s
	}
	second, r1, r2 := signer("license-2"), signer("list-1"), signer("list-2")
	device, err := second.SignLicense(&license.Payload{
		LicenseID: "controller-29", SerialNumber: "ORDER-29", ProductID: old.ProductID, CustomerID: "plant",
		Edition: license.EditionProfessional, LicenseType: license.LicenseTypeSubscription,
		IssuedAt: start, ExpiresAt: &expiry,
		DeviceBinding: license.DeviceBinding{Mode: license.DeviceModeSingle, DeviceIDs: []string{devFPA}},
	})
	requirePQ(t, err)
	publish := func(t *testing.T, s *issuer.DocumentSigner, at time.Time, seq uint64, revoked ...string) []byte {
		t.Helper()
		raw, err := s.SignRevocations(issuer.RevocationListOptions{
			ListID: "fleet", Sequence: seq, IssuedAt: at, ExpiresAt: at.AddDate(1, 0, 7),
			RevokedIDs: append([]string{"prior-revocation"}, revoked...),
		})
		requirePQ(t, err)
		return raw
	}

	// Public trust configuration. In 2029 both generations overlap. The old
	// issuance window closes in 2030, preserving valid pre-cutover signatures.
	keys := trustedRing(t, old)
	lists := license.NewKeyRing()
	requirePQ(t, keys.AddEncodedKey(license.KeyEntry{KeyID: first.KeyID, Enabled: true, NotAfter: &cutover}, first.PublicKey))
	requirePQ(t, keys.AddEncodedKey(license.KeyEntry{KeyID: second.KeyID(), Enabled: true, NotBefore: &start}, second.PublicKey()))
	requirePQ(t, lists.AddEncodedKey(license.KeyEntry{KeyID: r1.KeyID(), Enabled: true, NotAfter: &cutover}, r1.PublicKey()))
	requirePQ(t, lists.AddEncodedKey(license.KeyEntry{KeyID: r2.KeyID(), Enabled: true, NotBefore: &start}, r2.PublicKey()))
	ctx := license.ValidationContext{ProductID: old.ProductID, DeviceFingerprint: devFPA}
	check := func(t *testing.T, m *license.Manager, doc []byte, want error) {
		t.Helper()
		got, err := m.Validate(doc, ctx)
		if !errors.Is(err, want) || got.Valid() != (want == nil) {
			t.Fatalf("expected %v, got %v (%s)", want, err, got.Code())
		}
	}

	t.Run("2026_approved_migration_and_2031_expiry", func(t *testing.T) {
		dir := t.TempDir()
		list := publish(t, r1, old.Now, 1)
		m, err := bootDrill(t, dir, keys, lists, old.Now, list, 1)
		requirePQ(t, err)
		report, err := m.CheckMigration(old.License.Envelope, first.License.Envelope, ctx)
		requirePQ(t, err)
		if report.LicenseID != old.LicenseID || report.KeyID != first.KeyID || report.Algorithm != license.AlgorithmMLDSA65 {
			t.Fatal("unexpected migration report", report)
		}
		check(t, m, first.License.Envelope, nil)
		check(t, m, old.License.Envelope, license.ErrSignaturePolicy)
		later := cutover.AddDate(1, 0, 1)
		if _, err := bootDrill(t, dir, keys, lists, later, list, 1); !errors.Is(err, license.ErrRevocationExpired) {
			t.Fatalf("missed maintenance visit: %v", err)
		}
		m, err = bootDrill(t, dir, keys, lists, later, publish(t, r2, later, 6), 6)
		requirePQ(t, err)
		check(t, m, first.License.Envelope, license.ErrExpired)
		if _, err := m.CheckMigration(old.License.Envelope, first.License.Envelope, ctx); !errors.Is(err, license.ErrExpired) {
			t.Fatalf("expired migration: %v", err)
		}
	})

	t.Run("2029_overlap_2030_snapshot_recovery", func(t *testing.T) {
		dir := t.TempDir()
		before := publish(t, r1, start, 10)
		after := publish(t, r2, cutover, 11, old.LicenseID)
		m, err := bootDrill(t, dir, keys, lists, start, before, 10)
		requirePQ(t, err)
		check(t, m, first.License.Envelope, nil)
		check(t, m, device, nil)
		snapshot := map[string][]byte{}
		for _, name := range []string{"time", "lists"} {
			body, err := os.ReadFile(filepath.Join(dir, name))
			requirePQ(t, err)
			snapshot[name] = body
		}
		m, err = bootDrill(t, dir, keys, lists, cutover, after, 10)
		requirePQ(t, err)
		check(t, m, device, nil)
		check(t, m, first.License.Envelope, license.ErrRevoked)
		if _, err := m.CheckMigration(old.License.Envelope, first.License.Envelope, ctx); !errors.Is(err, license.ErrRevoked) {
			t.Fatalf("revoked migration: %v", err)
		}

		// The old list is still within its overlap window. With intact state
		// even the previous policy floor is sufficient to detect a replay.
		if _, err := bootDrill(t, dir, keys, lists, cutover, before, 10); !errors.Is(err, license.ErrRevocationStale) {
			t.Fatalf("replay after restart: %v", err)
		}
		// Restore both authentic files. A floor outside this snapshot is now
		// essential. Recover from the new signed list without resetting state.
		for name, body := range snapshot {
			requirePQ(t, os.WriteFile(filepath.Join(dir, name), body, 0o600))
		}
		if _, err := bootDrill(t, dir, keys, lists, cutover, before, 11); !errors.Is(err, license.ErrRevocationStale) {
			t.Fatalf("restored snapshot: %v", err)
		}
		m, err = bootDrill(t, dir, keys, lists, cutover, after, 11)
		requirePQ(t, err)
		check(t, m, first.License.Envelope, license.ErrRevoked)
		check(t, m, device, nil)

		// New publications from the retired list signer fail, even with a
		// higher sequence. The replacement retains both prior revocations.
		later := cutover.Add(time.Hour)
		late := publish(t, r1, later, 12, old.LicenseID)
		if _, err := bootDrill(t, dir, keys, lists, later, late, 11); !errors.Is(err, license.ErrKeyDisabled) {
			t.Fatalf("retired list issuer: %v", err)
		}
		next := publish(t, r2, later, 12, old.LicenseID, "additional-revocation")
		m, err = bootDrill(t, dir, keys, lists, later, next, 12)
		requirePQ(t, err)
		check(t, m, first.License.Envelope, license.ErrRevoked)
		check(t, m, device, nil)
	})

	t.Run("2029_to_2039_annual_visits_and_clock_recovery", func(t *testing.T) {
		dir := t.TempDir()
		// Only the new public keys remain in the controller image.
		active, current := license.NewKeyRing(), license.NewKeyRing()
		requirePQ(t, active.AddEncodedKey(license.KeyEntry{KeyID: second.KeyID(), Enabled: true, NotBefore: &start}, second.PublicKey()))
		requirePQ(t, current.AddEncodedKey(license.KeyEntry{KeyID: r2.KeyID(), Enabled: true, NotBefore: &start}, r2.PublicKey()))
		for year := 0; year <= 10; year++ {
			now := start.AddDate(year, 0, 0)
			seq := uint64(20 + year)
			list := publish(t, r2, now, seq, old.LicenseID)
			m, err := bootDrill(t, dir, active, current, now.Add(time.Hour), list, seq)
			requirePQ(t, err)
			if year == 10 {
				check(t, m, device, license.ErrExpired)
				break
			}
			check(t, m, device, nil)
			if year == 0 {
				check(t, m, first.License.Envelope, license.ErrKeyUnknown)
			}
			if year == 5 {
				m, err = bootDrill(t, dir, active, current, now, list, seq)
				requirePQ(t, err)
				check(t, m, device, license.ErrClockRollback)
				m, err = bootDrill(t, dir, active, current, now.Add(2*time.Hour), list, seq)
				requirePQ(t, err)
				check(t, m, device, nil)
				if result, err := m.Validate(device, license.ValidationContext{ProductID: old.ProductID, DeviceFingerprint: devFPB}); result.Valid() || !errors.Is(err, license.ErrDeviceMismatch) {
					t.Fatalf("device binding lost after recovery: %v", err)
				}
			}
		}
	})
}
