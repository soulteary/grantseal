package license_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/soulteary/grantseal/v2/internal/suite"
	"github.com/soulteary/grantseal/v2/pkg/license"
)

func requirePQ(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func trustedRing(t *testing.T, p interopPair) *license.KeyRing {
	t.Helper()
	r := license.NewKeyRing()
	requirePQ(t, r.AddEncodedKey(license.KeyEntry{KeyID: p.KeyID, Enabled: true}, p.PublicKey+"\n"))
	return r
}

func TestSignaturePolicyBoundaries(t *testing.T) {
	for _, a := range license.Algorithms() {
		for _, name := range []string{a.Name, string(a.Algorithm)} {
			got, err := license.ParseAlgorithm(name)
			if err != nil || got != a.Algorithm {
				t.Fatalf("algorithm %s: %v", name, err)
			}
		}
	}
	for _, s := range []string{"", "invalid", "ML-DSA-65 ", "none"} {
		if _, err := license.ParseAlgorithm(s); !errors.Is(err, license.ErrUnsupportedAlgorithm) {
			t.Fatal(s, err)
		}
		if _, err := license.ParsePolicy(s); !errors.Is(err, license.ErrSignaturePolicy) {
			t.Fatal(s, err)
		}
	}
	p := readInteropPair(t, "ml-dsa-65")
	r := trustedRing(t, p)
	pol, err := license.ParsePolicy("require-post-quantum")
	requirePQ(t, err)
	alg := p.Algorithm
	deadline := p.Now.Add(time.Hour)
	pol.AllowedAlgorithms = []license.Algorithm{alg}
	pol.MinProtocolVersion = 3
	pol.RetireAt = map[license.Algorithm]time.Time{alg: deadline}
	opt := license.WithSignaturePolicy(pol)
	pol.AllowedAlgorithms[0] = license.AlgorithmEd25519
	pol.RetireAt[alg] = p.Now
	m := license.NewManager(r, opt, license.WithClock(license.FixedClock{T: p.Now}))
	ctx := license.ValidationContext{ProductID: p.ProductID}
	if _, err := m.Validate(p.License.Envelope, ctx); err != nil {
		t.Fatal("settings were not snapshotted", err)
	}
	if _, err := m.Inspect(p.License.Envelope); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []license.SignaturePolicy{
		{},
		{Mode: "unknown"},
		{Mode: license.LegacyCompatible, MinProtocolVersion: 4},
		{Mode: license.LegacyCompatible, MinProtocolVersion: -1},
		{Mode: license.RequirePostQuantum, AllowedAlgorithms: []license.Algorithm{}},
		{Mode: license.RequirePostQuantum, AllowedAlgorithms: []license.Algorithm{alg, "new"}},
		{Mode: license.RequirePostQuantum, AllowedAlgorithms: []license.Algorithm{license.AlgorithmHybrid}},
		{Mode: license.RequirePostQuantum, RetireAt: map[license.Algorithm]time.Time{alg: p.Now}},
		{Mode: license.RequirePostQuantum, RetireAt: map[license.Algorithm]time.Time{alg: {}}},
		{Mode: license.RequirePostQuantum, RetireAt: map[license.Algorithm]time.Time{"bogus": deadline}},
	} {
		v, err := license.NewVerifier(r).VerifyDocument(p.License.Envelope, p.Now, tc)
		if !errors.Is(err, license.ErrSignaturePolicy) || v != nil {
			t.Fatalf("%+v: %v", tc, err)
		}
	}
	if _, err := license.NewManager(r, opt, license.WithClock(license.FixedClock{T: deadline})).Inspect(p.License.Envelope); !errors.Is(err, license.ErrSignaturePolicy) {
		t.Fatal(err)
	}
	if _, err := license.NewManager(r, opt, license.WithClock(unavailablePQClock{})).Inspect(p.License.Envelope); !errors.Is(err, license.ErrClockRollback) {
		t.Fatal(err)
	}
	old := readInteropPair(t, "ed25519")
	for _, deny := range []license.SignaturePolicy{
		{Mode: license.LegacyCompatible, MinProtocolVersion: 3},
		{Mode: license.LegacyCompatible, RetireAt: map[license.Algorithm]time.Time{old.Algorithm: p.Now}},
	} {
		if _, err := license.NewVerifier(trustedRing(t, old)).VerifyDocument(old.License.Envelope, p.Now, deny); !errors.Is(err, license.ErrSignaturePolicy) {
			t.Fatal(err)
		}
	}
	if _, err := license.NewVerifier(nil).VerifyDocument(p.License.Envelope, p.Now, pol); err == nil {
		t.Fatal("no ring")
	}
	if _, err := license.LoadRevocationListWithSignaturePolicy(nil, p.Revocation.Envelope, p.Now, license.RevocationPolicy{}, pol); err == nil {
		t.Fatal("no list ring")
	}
	weak, err := loadLegacyList(trustedRing(t, old), old.Revocation.Envelope, p.Now)
	requirePQ(t, err)
	ctx.Revocation = weak
	if _, err := m.Validate(p.License.Envelope, ctx); !errors.Is(err, license.ErrSignaturePolicy) {
		t.Fatalf("legacy list: %v", err)
	}
	if _, ok := m.CachedResult(); ok {
		t.Fatal("denied validation retained cache")
	}
}

type unavailablePQClock struct{}

func (unavailablePQClock) Now() (time.Time, error) { return time.Time{}, errors.New("offline") }

func TestV3KeyWindowsAndRotation(t *testing.T) {
	p := readInteropPair(t, "ml-dsa-65")
	r := trustedRing(t, p)
	pol := license.SignaturePolicy{Mode: license.RequirePostQuantum}
	verifier := license.NewVerifier(r)
	doc, err := verifier.VerifyDocument(p.License.Envelope, p.Now, pol)
	requirePQ(t, err)
	issued := doc.Payload.IssuedAt
	earlier, later := issued.Add(-time.Second), issued.Add(time.Second)
	for _, tc := range []struct {
		entry license.KeyEntry
		want  error
	}{
		{license.KeyEntry{}, license.ErrKeyDisabled},
		{license.KeyEntry{Enabled: true, Revoked: true}, license.ErrKeyRevoked},
		{license.KeyEntry{Enabled: true, NotBefore: &later}, license.ErrKeyDisabled},
		{license.KeyEntry{Enabled: true, NotAfter: &earlier}, license.ErrKeyDisabled},
		{license.KeyEntry{Enabled: true, NotBefore: &issued, NotAfter: &issued}, nil},
	} {
		tc.entry.KeyID = p.KeyID
		requirePQ(t, r.AddEncodedKey(tc.entry, p.PublicKey))
		_, err := verifier.VerifyDocument(p.License.Envelope, p.Now, pol)
		if !errors.Is(err, tc.want) {
			t.Fatal(err, tc.want)
		}
	}
	issued = later
	_, err = verifier.VerifyDocument(p.License.Envelope, p.Now, pol)
	requirePQ(t, err)
	next := readInteropPair(t, "hybrid")
	requirePQ(t, r.AddEncodedKey(license.KeyEntry{KeyID: next.KeyID, Enabled: true}, next.PublicKey))
	if len(r.KeyIDs()) != 2 {
		t.Fatal("rotation")
	}
	_, err = verifier.VerifyDocument(next.License.Envelope, p.Now, pol)
	requirePQ(t, err)
	if _, err = verifier.VerifyDocument(readInteropPair(t, "ml-dsa-87").License.Envelope, p.Now, pol); !errors.Is(err, license.ErrKeyUnknown) {
		t.Fatal(err)
	}
	if err := r.CheckKeyPolicy(license.KeyEntry{Enabled: true, NotAfter: &later}, time.Time{}); !errors.Is(err, license.ErrKeyDisabled) {
		t.Fatal(err)
	}
	// Use a fresh perpetual license so this wall-clock API test cannot age out.
	sk, err := suite.Generate(string(next.Algorithm))
	requirePQ(t, err)
	claims := *doc.Payload
	claims.IssuedAt = time.Now().UTC().Add(-time.Hour)
	claims.KeyID = next.KeyID
	claims.LicenseType = license.LicenseTypeLifetime
	claims.ExpiresAt = nil
	raw, err := license.CanonicalBytes(&claims)
	requirePQ(t, err)
	input, err := license.V3SigningInput(next.Algorithm, next.KeyID, license.PurposeLicense, raw)
	requirePQ(t, err)
	sig, err := sk.Sign(input)
	requirePQ(t, err)
	envelope, err := license.NewV3Envelope(next.Algorithm, next.KeyID, license.PurposeLicense, raw, sig).MarshalJSONIndent()
	requirePQ(t, err)
	path := filepath.Join(t.TempDir(), "hybrid.lic")
	requirePQ(t, os.WriteFile(path, envelope, 0o600))
	cfg := license.Config{KeyID: next.KeyID, PublicKey: license.EncodePublicKey(next.Algorithm, sk.Public().Bytes()), ProductID: next.ProductID}
	result, err := license.VerifyFileWithPolicy(path, cfg, license.SignaturePolicy{Mode: license.RequireHybrid})
	if err != nil || !result.Valid() {
		t.Fatalf("VerifyFileWithPolicy: %v", err)
	}
	if got, err := license.VerifyFile(path, cfg); err != nil || !got.Valid() {
		t.Fatalf("default rejected hybrid: %v", err)
	}
}

func TestVerificationKeySeparation(t *testing.T) {
	for _, id := range []string{"", "_bad", "/tmp", "a\x00b", "a b", "é", strings.Repeat("z", 129)} {
		if license.ValidV3KeyID(id) {
			t.Fatal(id)
		}
	}
	if !license.ValidV3KeyID("ID_1.a-2") {
		t.Fatal("valid id")
	}
	p := readInteropPair(t, "hybrid")
	raw, err := base64.URLEncoding.DecodeString(strings.Split(p.PublicKey, ":")[2])
	requirePQ(t, err)
	if license.EncodePublicKey(p.Algorithm, raw) != p.PublicKey || license.EncodePublicKey("bad", raw) != "" {
		t.Fatal("public key encoding")
	}
	ed := raw[len(raw)-32:]
	ml := raw[:len(raw)-32]
	if license.EncodePublicKey(license.AlgorithmEd25519, ed) != base64.URLEncoding.EncodeToString(ed) {
		t.Fatal("bad ed key")
	}
	ring := trustedRing(t, p)
	entry := license.KeyEntry{KeyID: "alias", Enabled: true}
	for _, e := range []error{
		ring.AddVerificationKey(entry, license.AlgorithmMLDSA65, ml),
		ring.AddVerificationKey(entry, license.AlgorithmEd25519, ed),
		ring.AddVerificationKey(entry, p.Algorithm, raw),
		ring.AddVerificationKey(license.KeyEntry{KeyID: p.KeyID}, license.AlgorithmMLDSA65, ml),
		ring.AddVerificationKey(license.KeyEntry{KeyID: p.KeyID}, license.AlgorithmEd25519, ed),
		ring.AddVerificationKey(license.KeyEntry{KeyID: "?"}, p.Algorithm, raw),
		ring.AddVerificationKey(license.KeyEntry{PublicKey: ed}, p.Algorithm, raw),
		ring.AddVerificationKey(entry, "unknown", raw),
		ring.AddVerificationKey(entry, p.Algorithm, raw[:32]),
		ring.AddEncodedKey(entry, strings.Repeat("z", 8193)),
		ring.AddEncodedKey(entry, "grantseal-public-v3:unknown:AAAA"),
		ring.AddEncodedKey(entry, "grantseal-public-v3:ML-DSA-65:AA\nAA"),
		ring.AddEncodedKey(entry, "grantseal-public-v3:ML-DSA-65:!!!!"),
	} {
		if e == nil {
			t.Fatal("key conflict or invalid input accepted")
		}
	}
	for alg, component := range map[license.Algorithm][]byte{license.AlgorithmMLDSA65: ml, license.AlgorithmEd25519: ed} {
		r := license.NewKeyRing()
		requirePQ(t, r.AddVerificationKey(entry, alg, component))
		for _, id := range []string{"other", entry.KeyID} {
			if err := r.AddVerificationKey(license.KeyEntry{KeyID: id}, p.Algorithm, raw); err == nil {
				t.Fatal("standalone reused as composite", alg, id)
			}
		}
	}
}

func TestEnvelopeV3StrictGrammar(t *testing.T) {
	p := readInteropPair(t, "hybrid")
	v := license.NewVerifier(trustedRing(t, p))
	pol := license.SignaturePolicy{Mode: license.RequireHybrid}
	reject := func(data []byte) {
		t.Helper()
		if result, err := v.VerifyDocument(data, p.Now, pol); err == nil || result != nil || license.CodeOf(err) == "" {
			t.Fatal("bad document accepted or unclassified", err)
		}
	}
	meta, err := license.DocumentInfo(p.License.Envelope)
	if err != nil || meta.ProtocolVersion != 3 || meta.KeyID != p.KeyID || meta.Algorithm != p.Algorithm {
		t.Fatal(meta, err)
	}
	old := readInteropPair(t, "ed25519")
	if info, err := license.DocumentInfo(old.License.Envelope); err != nil || info.ProtocolVersion != 2 {
		t.Fatal(info, err)
	}
	for _, s := range []string{"{", "{}", strings.Repeat("x", license.MaxLicenseFileSize+1)} {
		reject([]byte(s))
		if _, err := license.DocumentInfo([]byte(s)); err == nil {
			t.Fatal(s[:1])
		}
	}
	for _, replacement := range []string{`"Protocol_version"`, `"protocol_version":3,"protocol_version"`, `"algorithm":"X","protocol_version"`, `"extra":null,"protocol_version"`} {
		reject(bytes.Replace(p.License.Envelope, []byte(`"protocol_version"`), []byte(replacement), 1))
	}
	reject(bytes.Replace(p.License.Envelope, []byte(`"key_id"`), []byte(`"KEY_ID"`), 1))
	reject(p.Revocation.Envelope)
	if _, err := license.LoadRevocationListWithSignaturePolicy(trustedRing(t, p), p.License.Envelope, p.Now, license.RevocationPolicy{}, pol); err == nil {
		t.Fatal("license used as list")
	}
	var e license.EnvelopeV3
	requirePQ(t, json.Unmarshal(p.License.Envelope, &e))
	sig, err := base64.URLEncoding.DecodeString(e.Signatures[0])
	requirePQ(t, err)
	for _, change := range []func(*license.EnvelopeV3){
		func(x *license.EnvelopeV3) { x.ProtocolVersion = 4 },
		func(x *license.EnvelopeV3) { x.Algorithm = "hybrid" },
		func(x *license.EnvelopeV3) { x.Algorithm = license.AlgorithmMLDSA65 },
		func(x *license.EnvelopeV3) { x.KeyID = "wrong" },
		func(x *license.EnvelopeV3) { x.Payload = "" }, func(x *license.EnvelopeV3) { x.Payload = "AA\r\nAA" },
		func(x *license.EnvelopeV3) { x.Payload = "AB==" }, func(x *license.EnvelopeV3) { x.Payload = "e30=" },
		func(x *license.EnvelopeV3) { x.Signatures = nil }, func(x *license.EnvelopeV3) { x.Signatures = []string{"", ""} },
		func(x *license.EnvelopeV3) { x.Signatures = []string{strings.Repeat("!", len(e.Signatures[0]))} },
		func(x *license.EnvelopeV3) { x.Signatures = []string{strings.Repeat("A", len(e.Signatures[0]))} },
		func(x *license.EnvelopeV3) { x.Signatures = []string{strings.Repeat("A", 8193)} },
		func(x *license.EnvelopeV3) {
			x.Signatures = []string{base64.URLEncoding.EncodeToString(sig[:len(sig)-64])}
		},
	} {
		x := e
		change(&x)
		data, err := json.Marshal(x)
		requirePQ(t, err)
		reject(data)
	}
}

func TestV3AuthenticatedFields(t *testing.T) {
	alg := license.AlgorithmMLDSA44
	p := readInteropPair(t, "ml-dsa-44")
	signer, err := suite.Generate(string(alg))
	requirePQ(t, err)
	ring := license.NewKeyRing()
	for _, id := range []string{p.KeyID, "alias"} {
		requirePQ(t, ring.AddVerificationKey(license.KeyEntry{KeyID: id, Enabled: true}, alg, signer.Public().Bytes()))
	}
	pol := license.SignaturePolicy{Mode: license.RequirePostQuantum}
	for _, tc := range []struct {
		raw  string
		want error
	}{
		{p.License.Canonical, nil},
		{" " + p.License.Canonical, license.ErrNonCanonicalPayload},
		{strings.Replace(p.License.Canonical, p.KeyID, "alias", 1), license.ErrKeyIDMismatch},
		{strings.Replace(p.License.Canonical, `"schema_version":2`, `"schema_version":3`, 1), license.ErrUnsupportedSchema},
	} {
		input, err := license.V3SigningInput(alg, p.KeyID, license.PurposeLicense, []byte(tc.raw))
		requirePQ(t, err)
		sig, err := signer.Sign(input)
		requirePQ(t, err)
		e := license.NewV3Envelope(alg, p.KeyID, license.PurposeLicense, []byte(tc.raw), sig)
		data, err := e.MarshalJSONIndent()
		requirePQ(t, err)
		_, err = license.NewVerifier(ring).VerifyDocument(data, p.Now, pol)
		if !errors.Is(err, tc.want) {
			t.Fatal(err, tc.want)
		}
		e.KeyID = "alias"
		data, err = e.MarshalJSONIndent()
		requirePQ(t, err)
		if _, err = license.NewVerifier(ring).VerifyDocument(data, p.Now, pol); !errors.Is(err, license.ErrSignatureInvalid) {
			t.Fatal("key ID not authenticated", err)
		}
		e.Purpose = license.PurposeRevocation
		data, err = e.MarshalJSONIndent()
		requirePQ(t, err)
		if _, err = license.LoadRevocationListWithSignaturePolicy(ring, data, p.Now, license.RevocationPolicy{}, pol); !errors.Is(err, license.ErrSignatureInvalid) {
			t.Fatal("purpose was not bound", err)
		}
	}
}

func TestV3LimitsAndKeyType(t *testing.T) {
	p := readInteropPair(t, "ml-dsa-44")
	alg := p.Algorithm
	body := []byte(p.License.Canonical)
	tooLong := make([]byte, license.MaxLicenseFileSize)
	sig := make([]byte, 2420)
	for _, e := range []*license.EnvelopeV3{
		nil,
		license.NewV3Envelope(alg, p.KeyID, "other", body, sig),
		license.NewV3Envelope(alg, p.KeyID, license.PurposeLicense, nil, sig),
		license.NewV3Envelope(alg, p.KeyID, license.PurposeLicense, body, nil),
		license.NewV3Envelope(alg, p.KeyID, license.PurposeLicense, tooLong, sig),
		license.NewV3Envelope(alg, p.KeyID, license.PurposeLicense, tooLong[:48000], sig),
	} {
		if _, err := e.MarshalJSONIndent(); err == nil {
			t.Fatal("accepted invalid output")
		}
		if e == nil || e.Purpose != "license" || e.Payload == "" {
			if _, err := e.SigningInput(); err == nil {
				t.Fatal("invalid signing input")
			}
		}
	}
	for _, raw := range [][]byte{nil, tooLong} {
		if _, err := license.V3SigningInput(alg, p.KeyID, license.PurposeLicense, raw); err == nil {
			t.Fatal("invalid payload size")
		}
	}
	if _, err := license.V3SigningInput(alg, "!", license.PurposeLicense, body); err == nil {
		t.Fatal("invalid identifier")
	}
	var wrong license.EnvelopeV3
	requirePQ(t, json.Unmarshal(p.License.Envelope, &wrong))
	wrong.Algorithm = license.AlgorithmMLDSA65
	forged, err := json.Marshal(wrong)
	requirePQ(t, err)
	if _, err = license.NewVerifier(trustedRing(t, p)).VerifyDocument(forged, p.Now, license.SignaturePolicy{Mode: license.LegacyCompatible}); !errors.Is(err, license.ErrUnsupportedAlgorithm) {
		t.Fatal(err)
	}
}

func TestV3RevocationReplay(t *testing.T) {
	p := readInteropPair(t, "ml-dsa-65")
	sk, err := suite.Generate(string(p.Algorithm))
	requirePQ(t, err)
	ring := license.NewKeyRing()
	entry := license.KeyEntry{KeyID: p.KeyID, Enabled: true}
	requirePQ(t, ring.AddVerificationKey(entry, p.Algorithm, sk.Public().Bytes()))
	store := license.NewMemRevocationStateStore()
	pol := license.SignaturePolicy{Mode: license.RequirePostQuantum}
	accept := func(seq uint64, id string, schema int, at time.Time) error {
		expiry := at.Add(time.Hour)
		rl := license.RevocationList{SchemaVersion: schema, ListID: "stable", Sequence: seq, IssuedAt: at, ExpiresAt: &expiry, KeyID: p.KeyID, RevokedIDs: []string{id}}
		body, err := license.CanonicalRevocationBytes(&rl)
		requirePQ(t, err)
		msg, err := license.V3SigningInput(p.Algorithm, p.KeyID, license.PurposeRevocation, body)
		requirePQ(t, err)
		sig, err := sk.Sign(msg)
		requirePQ(t, err)
		raw, err := license.NewV3Envelope(p.Algorithm, p.KeyID, license.PurposeRevocation, body, sig).MarshalJSONIndent()
		requirePQ(t, err)
		list, err := license.LoadRevocationListWithSignaturePolicy(ring, raw, p.Now, license.RevocationPolicy{StateStore: store, AllowLegacyV1: true}, pol)
		if err == nil && !list.IsRevoked(id) {
			t.Fatal("missing revocation")
		}
		return err
	}
	requirePQ(t, accept(1, "a", 2, p.Now))
	requirePQ(t, accept(2, "b", 2, p.Now))
	requirePQ(t, accept(2, "b", 2, p.Now))
	if err := accept(1, "a", 2, p.Now); !errors.Is(err, license.ErrRevocationStale) {
		t.Fatal(err)
	}
	if err := accept(2, "c", 2, p.Now); !errors.Is(err, license.ErrRevocationRollback) {
		t.Fatal(err)
	}
	if err := accept(3, "d", 1, p.Now); !errors.Is(err, license.ErrUnsupportedSchema) {
		t.Fatal(err)
	}
	if err := accept(3, "d", 2, p.Now.Add(-2*time.Hour)); !errors.Is(err, license.ErrRevocationExpired) {
		t.Fatal(err)
	}
	if err := accept(3, "d", 2, p.Now.Add(2*time.Hour)); !errors.Is(err, license.ErrRevocationFromFuture) {
		t.Fatal(err)
	}
	after := p.Now.Add(time.Hour)
	entry.NotBefore = &after
	requirePQ(t, ring.AddVerificationKey(entry, p.Algorithm, sk.Public().Bytes()))
	if err := accept(3, "d", 2, p.Now); !errors.Is(err, license.ErrKeyDisabled) {
		t.Fatal(err)
	}
	state, err := store.LoadRevocationState("stable")
	if err != nil || state.Sequence != 2 {
		t.Fatal("rejected list advanced the state", err)
	}
}
