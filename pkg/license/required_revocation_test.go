package license_test

import (
	"errors"
	"testing"
	"time"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

func TestRequiredListIsEnforcedAtEveryValidation(t *testing.T) {
	s, pub := testKeyPair(t, "k1")
	ring := ringWith(t, "k1", pub)
	now := time.Now().UTC().Truncate(time.Second)
	req := baseRequest()
	req.IssuedAt = ptr(now.Add(-time.Hour))
	data := issueBytes(t, s, req)
	end := now.Add(time.Minute)
	list := revV2(t, s, 8, now, end, "other")
	// Even a list loaded in archival mode cannot extend this client's window.
	provider, err := license.LoadRevocationListWithPolicy(ring, list, end.Add(time.Hour),
		license.RevocationPolicy{}.WithoutFreshness())
	requirePQ(t, err)
	clock := &license.FixedClock{T: now}
	manager := func(id string, n uint64, rp license.RevocationProvider) *license.Manager {
		return license.NewManager(ring, license.WithClock(clock), license.WithRevocation(rp),
			license.WithRequiredRevocation(id, n))
	}
	ctx := license.ValidationContext{ProductID: req.ProductID, ClockSkew: 24 * time.Hour}
	reject := func(m *license.Manager, want error) {
		t.Helper()
		got, err := m.Validate(data, ctx)
		if got.Valid() || !errors.Is(err, want) || got.Code() != license.CodeOf(want) {
			t.Fatalf("got %v, %v, want %v", got.Code(), err, want)
		}
		if _, ok := m.CachedResult(); ok {
			t.Fatal("cached rejected result")
		}
	}
	reject(manager("list-test", 8, nil), license.ErrRevocationRequired)
	reject(manager("list-test", 8, license.NewStaticRevocation()), license.ErrRevocationRequired)
	reject(manager("other", 8, provider), license.ErrRevocationListMismatch)
	reject(manager("list-test", 9, provider), license.ErrRevocationStale)
	reject(manager("", 8, provider), license.ErrMalformed)
	m := manager("list-test", 8, provider)
	ctx.Revocation = license.NewStaticRevocation()
	reject(m, license.ErrRevocationRequired)
	ctx.Revocation = nil
	clock.T = now.Add(-time.Nanosecond)
	reject(m, license.ErrRevocationFromFuture)
	clock.T = now
	if _, err := m.Validate(data, ctx); err != nil {
		t.Fatal(err)
	}
	clock.T = end.Add(-time.Nanosecond)
	if _, ok := m.CachedResult(); !ok {
		t.Fatal("cache expired early")
	}
	req.LicenseType = license.LicenseTypeLifetime
	req.ExpiresAt = nil
	lifetime := issueBytes(t, s, req)
	perpetual := manager("list-test", 8, provider)
	if _, err := perpetual.Validate(lifetime, ctx); err != nil {
		t.Fatal(err)
	}
	clock.T = end
	if _, ok := perpetual.CachedResult(); ok {
		t.Fatal("perpetual license cached past required list expiry")
	}
	if _, err := perpetual.Validate(lifetime, ctx); !errors.Is(err, license.ErrRevocationExpired) {
		t.Fatalf("perpetual license accepted expired list: %v", err)
	}
	if _, ok := m.CachedResult(); ok {
		t.Fatal("expired list left a fresh cache entry")
	}
	reject(m, license.ErrRevocationExpired)
}
