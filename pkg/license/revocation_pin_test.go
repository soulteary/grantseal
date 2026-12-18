package license_test

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/soulteary/grantseal/v2/internal/issuer"
	"github.com/soulteary/grantseal/v2/pkg/license"
)

func TestRevocationListPinAcrossSuites(t *testing.T) {
	for _, suite := range license.Algorithms() {
		t.Run(suite.Name, func(t *testing.T) {
			pair := readInteropPair(t, suite.Name)
			ring := license.NewKeyRing()
			if err := ring.AddEncodedKey(license.KeyEntry{KeyID: pair.KeyID, Enabled: true}, pair.PublicKey); err != nil {
				t.Fatal(err)
			}

			const id = "fixture-revocations"
			store := license.NewMemRevocationStateStore()
			base := license.RevocationPolicy{StateStore: store}
			load := func(pol license.RevocationPolicy) (license.RevocationProvider, error) {
				return license.LoadRevocationListWithSignaturePolicy(ring, pair.Revocation.Envelope, pair.Now,
					pol, license.SignaturePolicy{Mode: license.LegacyCompatible})
			}

			for _, tc := range []struct {
				id  string
				min uint64
				err error
			}{
				{"", 1, license.ErrMalformed},
				{" " + id, 1, license.ErrMalformed},
				{id + "\t", 1, license.ErrMalformed},
				{id, 0, license.ErrMalformed},
				{"Fixture-revocations", 7, license.ErrRevocationListMismatch},
				{id, 8, license.ErrRevocationStale},
			} {
				rp, err := load(base.WithList(tc.id, tc.min))
				if rp != nil || !errors.Is(err, tc.err) {
					t.Fatalf("list %q minimum %d: expected %v, got %v", tc.id, tc.min, tc.err, err)
				}
			}
			if mark, err := store.LoadRevocationState(id); err != nil || mark != nil {
				t.Fatalf("rejected list persisted a mark: %v, %v", mark, err)
			}

			// The floor is inclusive. Check the unpinned path after taking
			// several policy copies, including a copy with invalid settings.
			for _, policy := range []license.RevocationPolicy{base.WithList(id, 7), base.WithList(id, 6), base} {
				rp, err := load(policy)
				if err != nil || !rp.IsRevoked(pair.LicenseID) {
					t.Fatalf("list was not accepted: %v", err)
				}
				info, ok := license.VerifiedRevocationInfo(rp)
				if !ok || info.ListID != id || info.Sequence != 7 || info.Algorithm != pair.Algorithm ||
					info.KeyID != pair.KeyID || !info.IssuedAt.Before(pair.Now) || !info.ExpiresAt.After(pair.Now) {
					t.Fatalf("unexpected verified metadata: %+v", info)
				}
				info.Sequence++
				if again, ok := license.VerifiedRevocationInfo(rp); !ok || again.Sequence != 7 {
					t.Fatal("caller mutation changed the verified sequence")
				}
			}
			if mark, err := store.LoadRevocationState(id); err != nil || mark == nil || mark.Sequence != 7 {
				t.Fatalf("missing accepted mark: %v, %v", mark, err)
			}
		})
	}
}

func TestRevocationListPinStillChecksReplayAndExpiry(t *testing.T) {
	signer, pub := testKeyPair(t, "k1")
	ring := ringWith(t, "k1", pub)
	now := time.Now().UTC()
	pol := license.RevocationPolicy{StateStore: license.NewMemRevocationStateStore()}.WithList("list-test", 4)
	for _, tc := range []struct {
		sequence uint64
		id       string
		err      error
	}{
		{5, "a", nil},
		{4, "b", license.ErrRevocationStale},
		{5, "b", license.ErrRevocationRollback},
		{6, "b", nil},
	} {
		data := revV2(t, signer, tc.sequence, now, now.Add(time.Hour), tc.id)
		rp, err := license.LoadRevocationListWithPolicy(ring, data, now, pol)
		if !errors.Is(err, tc.err) || (rp != nil) != (tc.err == nil) {
			t.Fatalf("sequence=%d id=%q: got %v, want %v", tc.sequence, tc.id, err, tc.err)
		}
	}
	expired := revV2(t, signer, 7, now.Add(-2*time.Hour), now.Add(-time.Hour), "a")
	if _, err := license.LoadRevocationListWithPolicy(ring, expired, now, pol); !errors.Is(err, license.ErrRevocationExpired) {
		t.Fatalf("expiry check failed: %v", err)
	}
	relaxed := pol.WithoutFreshness().WithList("another-list", 4)
	if _, err := license.LoadRevocationListWithPolicy(ring, expired, now, relaxed); !errors.Is(err, license.ErrRevocationListMismatch) {
		t.Fatalf("relaxing freshness lost the list pin: %v", err)
	}
}

func TestPinnedListWindowPrecedesReplayState(t *testing.T) {
	s, pub := testKeyPair(t, "k1")
	ring := ringWith(t, "k1", pub)
	start := time.Now().UTC().Truncate(time.Second)
	end := start.Add(time.Hour)
	raw := revV2(t, s, 17, start, end, "other")
	store := license.NewMemRevocationStateStore()
	base := license.RevocationPolicy{ClockSkew: time.Minute}
	pinned := base.WithList("list-test", 17)
	pinned.StateStore = store
	for _, tc := range []struct {
		at   time.Time
		want error
	}{
		{start.Add(-time.Nanosecond), license.ErrRevocationFromFuture},
		{end, license.ErrRevocationExpired},
	} {
		_, err := license.LoadRevocationListWithPolicy(ring, raw, tc.at, base)
		requirePQ(t, err) // Preserve opt-in behavior for unpinned clients.
		if _, err := license.LoadRevocationListWithPolicy(ring, raw, tc.at, pinned); !errors.Is(err, tc.want) {
			t.Fatalf("expected %v, got %v", tc.want, err)
		}
		if mark, err := store.LoadRevocationState("list-test"); err != nil || mark != nil {
			t.Fatal("out-of-window list advanced state", mark, err)
		}
	}
	for _, at := range []time.Time{start, end.Add(-time.Nanosecond)} {
		_, err := license.LoadRevocationListWithPolicy(ring, raw, at, pinned)
		requirePQ(t, err)
	}
}

func TestRevocationListPinRejectsLegacyProviders(t *testing.T) {
	signer, pub := testKeyPair(t, "k1")
	ring := ringWith(t, "k1", pub)
	env, err := issuer.BuildRevocationList(signer, []string{"revoked"}) //nolint:staticcheck // explicit v1 compatibility test
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	pol := license.RevocationPolicy{}.AllowLegacyV1Revocation()
	legacy, err := license.LoadRevocationListWithPolicy(ring, data, time.Now(), pol)
	if err != nil {
		t.Fatal(err)
	}
	for _, rp := range []license.RevocationProvider{nil, legacy, license.NewStaticRevocation()} {
		if info, ok := license.VerifiedRevocationInfo(rp); ok || info != (license.RevocationInfo{}) {
			t.Fatalf("unexpected metadata for %T", rp)
		}
	}
	pinned := pol.WithList("list-test", 1)
	if rp, err := license.LoadRevocationListWithPolicy(ring, data, time.Now(), pinned); rp != nil || !errors.Is(err, license.ErrUnsupportedSchema) {
		t.Fatalf("v1 bypassed the pin: %v", err)
	}
}
