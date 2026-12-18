package license_test

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

// Policies must have one deterministic interpretation. A failed parse must
// never leave the caller with partially initialized trust settings.
func FuzzSignaturePolicyJSON(f *testing.F) {
	for _, seed := range []string{
		`{"mode":"legacy-only"}`,
		`{"mode":"require-hybrid","allowed_algorithms":["hybrid"]}`,
		`{"mode":"require-post-quantum","min_protocol_version":3,"retire_at":{"ed25519":"2030-01-01T00:00:00Z"}}`,
		`{"mode":"legacy-compatible","mode":"legacy-only"}`,
		`{"mode":"require-hybrid","retire_at":{"hybrid":"2029-01-01T23:59:59.1+08:00"}}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := license.ParseSignaturePolicyJSON(raw)
		if err != nil {
			if !errors.Is(err, license.ErrSignaturePolicy) || !reflect.DeepEqual(p, license.SignaturePolicy{}) {
				t.Fatal("expected a policy error and empty settings")
			}
			return
		}
		if len(raw) > license.MaxSignaturePolicySize {
			t.Fatal("policy exceeds size limit")
		}
		if _, err := license.ParsePolicy(string(p.Mode)); err != nil {
			t.Fatal("accepted an unknown mode")
		}
		replayed, err := license.ParseSignaturePolicyJSON(raw)
		if err != nil || !reflect.DeepEqual(p, replayed) {
			t.Fatal("unstable policy")
		}
		if _, err := license.ParseSignaturePolicyJSON(bytes.Join([][]byte{raw, raw}, []byte(" "))); !errors.Is(err, license.ErrSignaturePolicy) {
			t.Fatal("accepted concatenated policies")
		}
	})
}
