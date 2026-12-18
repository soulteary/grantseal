package license_test

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

func TestParseSignaturePolicyJSON(t *testing.T) {
	for _, mode := range []license.PolicyMode{
		license.LegacyOnly, license.LegacyCompatible, license.RequirePostQuantum, license.RequireHybrid,
	} {
		raw := fmt.Sprintf(`{"mode":%q}`, mode)
		p, err := license.ParseSignaturePolicyJSON([]byte(raw))
		if err != nil || !reflect.DeepEqual(p, license.SignaturePolicy{Mode: mode}) {
			t.Fatalf("%s: got %+v, %v", mode, p, err)
		}
	}
	raw := `{
        "mode":"legacy-compatible",
        "min_protocol_version":2,
        "allowed_algorithms":["ed25519","ml-dsa-44","ml-dsa-65","ml-dsa-87","hybrid"],
        "retire_at":{"ed25519":"2030-01-01T08:00:00.123456789+08:00","ml-dsa-44":"2031-01-01T00:00:00Z"}
    }`
	// The size bound includes whitespace and permits the exact limit.
	raw += strings.Repeat(" ", license.MaxSignaturePolicySize-len(raw))
	got, err := license.ParseSignaturePolicyJSON([]byte(raw))
	want := license.SignaturePolicy{
		Mode: license.LegacyCompatible, MinProtocolVersion: 2,
		AllowedAlgorithms: []license.Algorithm{
			license.AlgorithmEd25519, license.AlgorithmMLDSA44, license.AlgorithmMLDSA65,
			license.AlgorithmMLDSA87, license.AlgorithmHybrid,
		},
		RetireAt: map[license.Algorithm]time.Time{
			license.AlgorithmEd25519: time.Date(2030, 1, 1, 0, 0, 0, 123456789, time.UTC),
			license.AlgorithmMLDSA44: time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC),
		},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, %v", got, err)
	}
	if _, err := license.ParseSignaturePolicyJSON([]byte(raw + " ")); !errors.Is(err, license.ErrSignaturePolicy) {
		t.Fatalf("oversize policy: %v", err)
	}
	_, err = license.ParseSignaturePolicyJSON([]byte(`{"mode":"require-hybrid","allowed_algorithms":["hybrid"],"retire_at":{}}`))
	requirePQ(t, err)
}

func TestSignaturePolicyJSONRejectsAmbiguity(t *testing.T) {
	for i, raw := range []string{
		"", "null", "[]", "{}", `{"retire_at":{}}`, `{"mode":`,
		`{"mode":"legacy-only"} null`, `{"mode":"legacy-only"}!`,
		`{"mode":null}`, `{"mode":true}`, `{"mode":"unknown"}`, `{"mode":"Legacy-Only"}`,
		`{"mode":"legacy-only","sensitive-example":"sensitive-example"}`,
		`{"mode":"legacy-only","mode":"legacy-compatible"}`,
		`{"mode":"legacy-only","\u006dode":"legacy-compatible"}`,
		`{"mode":"legacy-only","Mode":"legacy-compatible"}`,
		`{"mode":"legacy-only","MIN_PROTOCOL_VERSION":2}`,
		`{"mode":"legacy-only","min_protocol_version":null}`,
		`{"mode":"legacy-only","min_protocol_version":"2"}`,
		`{"mode":"legacy-only","min_protocol_version":2.0}`,
		`{"mode":"legacy-compatible","min_protocol_version":0}`,
		`{"mode":"legacy-compatible","min_protocol_version":1}`,
		`{"mode":"legacy-compatible","min_protocol_version":4}`,
		`{"mode":"legacy-only","min_protocol_version":3}`,
		`{"mode":"legacy-compatible","min_protocol_version":3,"allowed_algorithms":["ed25519","ml-dsa-65"]}`,
		`{"mode":"require-post-quantum","allowed_algorithms":["ed25519"]}`,
		`{"mode":"require-hybrid","allowed_algorithms":["hybrid","ml-dsa-65"]}`,
		`{"mode":"legacy-only","allowed_algorithms":["hybrid"]}`,
		`{"mode":"legacy-compatible","allowed_algorithms":null}`,
		`{"mode":"legacy-compatible","allowed_algorithms":[]}`,
		`{"mode":"legacy-compatible","allowed_algorithms":[null]}`,
		`{"mode":"legacy-compatible","allowed_algorithms":"hybrid"}`,
		`{"mode":"legacy-compatible","allowed_algorithms":["hybrid","hybrid"]}`,
		`{"mode":"legacy-compatible","allowed_algorithms":["ML-DSA-65"]}`,
		`{"mode":"legacy-compatible","allowed_algorithms":["sensitive-example"]}`,
		`{"mode":"legacy-compatible","retire_at":null}`,
		`{"mode":"legacy-compatible","retire_at":[]}`,
		`{"mode":"legacy-compatible","retire_at":{"hybrid":null}}`,
		`{"mode":"legacy-compatible","retire_at":{"Ed25519":"2030-01-01T00:00:00Z"}}`,
		`{"mode":"legacy-compatible","retire_at":{"hybrid":"2030-01-01T00:00:00Z","hybrid":"2031-01-01T00:00:00Z"}}`,
	} {
		assertInvalidSignaturePolicy(t, i, raw)
	}
	for i, cutoff := range []string{
		"sensitive-example", "0001-01-01T00:00:00Z", "2030-02-29T00:00:00Z",
		"2030-01-01", "2030-01-01T00:00:00", "2030-01-01T0:00:00Z",
		"2030-01-01T00:00:00+24:00", "2030-01-01T00:00:00-02:60",
		"2030-01-01T00:00:00,5Z", "2030-01-01T00:00:00.1234567891Z",
	} {
		raw := fmt.Sprintf(`{"mode":"require-hybrid","retire_at":{"hybrid":%q}}`, cutoff)
		assertInvalidSignaturePolicy(t, i, raw)
	}
}

func assertInvalidSignaturePolicy(t *testing.T, i int, raw string) {
	t.Helper()
	got, err := license.ParseSignaturePolicyJSON([]byte(raw))
	if !errors.Is(err, license.ErrSignaturePolicy) || license.CodeOf(err) != license.CodeSignaturePolicy ||
		!reflect.DeepEqual(got, license.SignaturePolicy{}) || errors.Unwrap(err) != nil ||
		strings.Contains(err.Error(), "sensitive-example") {
		t.Fatalf("case %d returned %+v, %v", i, got, err)
	}
}

func TestSignaturePolicyJSONEnforcesRetirementOnBothPurposes(t *testing.T) {
	v := readInteropPair(t, "ml-dsa-65")
	ring := trustedRing(t, v)
	raw := fmt.Sprintf(`{
        "mode":"require-post-quantum",
        "min_protocol_version":3,
        "allowed_algorithms":["ml-dsa-65"],
        "retire_at":{"ed25519":"2020-01-01T00:00:00Z","ml-dsa-65":%q}
    }`, v.Now.Add(time.Nanosecond).Format(time.RFC3339Nano))
	p, err := license.ParseSignaturePolicyJSON([]byte(raw))
	requirePQ(t, err)
	for _, tc := range []struct {
		offset time.Duration
		want   error
	}{{0, nil}, {time.Nanosecond, license.ErrSignaturePolicy}, {time.Second, license.ErrSignaturePolicy}} {
		at := v.Now.Add(tc.offset)
		_, licErr := license.NewVerifier(ring).VerifyDocument(v.License.Envelope, at, p)
		_, revErr := license.LoadRevocationListWithSignaturePolicy(ring, v.Revocation.Envelope, at, license.RevocationPolicy{}, p)
		if !errors.Is(licErr, tc.want) || !errors.Is(revErr, tc.want) {
			t.Fatalf("%v: license %v, revocation %v, want %v", tc.offset, licErr, revErr, tc.want)
		}
	}
}
