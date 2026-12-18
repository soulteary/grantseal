package license_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/soulteary/grantseal/v2/internal/issuer"
	"github.com/soulteary/grantseal/v2/pkg/license"
)

// testKeyPair generates an ephemeral Ed25519 key pair for tests. Private keys
// are NEVER committed; they are created at runtime here.
func testKeyPair(t *testing.T, keyID string) (*issuer.Signer, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	s, err := issuer.NewSigner(keyID, priv)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	return s, pub
}

// ringWith builds a KeyRing containing the given key.
func ringWith(t *testing.T, keyID string, pub ed25519.PublicKey) *license.KeyRing {
	t.Helper()
	r := license.NewKeyRing()
	if err := r.AddPublicKey(keyID, pub); err != nil {
		t.Fatalf("add pubkey: %v", err)
	}
	return r
}

// newTestManager builds a Manager for tests. It opts into unscoped product
// validation by default so tests that exercise dimensions other than product
// scoping (device/version/expiry/etc.) do not each have to pass a ProductID.
// Tests that specifically exercise product scoping construct their Manager with
// license.NewManager directly. Extra options are appended after the opt-out.
func newTestManager(ring *license.KeyRing, opts ...license.Option) *license.Manager {
	all := append([]license.Option{license.WithUnscopedProductValidation()}, opts...)
	return legacyManager(ring, all...)
}

// ptr returns a pointer to t.
func ptr(t time.Time) *time.Time { return &t }

// Valid device-binding fingerprint values for tests. Scheme A (see
// pkg/fingerprint) requires every device_id to be a strictly-parseable
// versioned fingerprint ("fp:v<N>:<algo>:<digest>", 64-hex digest) or an
// explicit "opaque:<ns>:<value>". These constants replace the legacy bare
// "sha256:abc" strings that validateStatic now rejects; each 64-hex body is a
// distinct, arbitrary-but-valid digest so mismatch tests still mismatch.
const (
	// devFPA / devFPB / devFPC are distinct valid v2 fingerprints.
	devFPA = "fp:v2:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	devFPB = "fp:v2:sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	devFPC = "fp:v2:sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	// devFPOther is a valid-but-different fingerprint used by mismatch tests.
	devFPOther = "fp:v2:sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

// baseRequest returns a minimal valid issue request for `keyID`.
func baseRequest() issuer.IssueRequest {
	now := time.Now().UTC()
	return issuer.IssueRequest{
		ProductID:   "acme-app",
		CustomerID:  "cust_1",
		Edition:     license.EditionProfessional,
		LicenseType: license.LicenseTypeSubscription,
		IssuedAt:    &now,
		ExpiresAt:   ptr(now.Add(365 * 24 * time.Hour)),
		DeviceBinding: license.DeviceBinding{
			Mode: license.DeviceModeNone,
		},
	}
}

// issueBytes issues a license and returns its envelope JSON bytes.
func issueBytes(t *testing.T, s *issuer.Signer, req issuer.IssueRequest) []byte {
	t.Helper()
	env, err := issuer.Issue(s, req)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	data, err := env.MarshalJSONIndent()
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	return data
}

// signRaw signs a caller-provided payload WITHOUT running the static validation
// that Signer.SignPayload now enforces, so tests can craft deliberately invalid
// payloads (bad schema, unknown enum, missing fields) that still carry a valid
// signature to exercise the client's rejection paths. It canonicalizes the
// payload as-is and signs those bytes with the license signing domain, so the
// only difference from SignPayload is the skipped validation. Callers must
// stamp key_id / schema_version on the payload themselves.
func signRaw(t *testing.T, s *issuer.Signer, p *license.Payload) (*license.Envelope, error) {
	t.Helper()
	canonical, err := license.CanonicalBytes(p)
	if err != nil {
		return nil, err
	}
	sig := issuer.SignLicenseBytes(s, canonical)
	return license.NewEnvelope(license.AlgorithmEd25519, p.KeyID, canonical, sig), nil
}

// buildRevocation signs a v2 revocation list for the given license IDs, valid
// for a wide window around now so tests that just need "a working revocation
// list" pass the default strict LoadRevocationList policy.
func buildRevocation(t *testing.T, s *issuer.Signer, ids ...string) (*license.RevocationEnvelope, error) {
	t.Helper()
	now := time.Now().UTC()
	return issuer.BuildRevocationListV2(s, issuer.RevocationListOptions{
		ListID:     "list-test",
		Sequence:   1,
		IssuedAt:   now,
		ExpiresAt:  now.Add(365 * 24 * time.Hour),
		RevokedIDs: ids,
	})
}

// testKeyPairF is the *testing.F variant of testKeyPair for fuzz seeds.
func testKeyPairF(f *testing.F, keyID string) (*issuer.Signer, ed25519.PublicKey) {
	f.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatalf("generate key: %v", err)
	}
	s, err := issuer.NewSigner(keyID, priv)
	if err != nil {
		f.Fatalf("new signer: %v", err)
	}
	return s, pub
}

// issueBytesF issues a base license for fuzz seeding.
func issueBytesF(f *testing.F, s *issuer.Signer) []byte {
	f.Helper()
	env, err := issuer.Issue(s, baseRequest())
	if err != nil {
		f.Fatalf("issue: %v", err)
	}
	data, err := env.MarshalJSONIndent()
	if err != nil {
		f.Fatalf("marshal: %v", err)
	}
	return data
}

// The historical tests issue Ed25519 fixtures. Keep the compatibility choice
// explicit and local to those tests. Per-test options still take precedence.
func legacyManager(ring *license.KeyRing, opts ...license.Option) *license.Manager {
	opt := license.WithSignaturePolicy(license.SignaturePolicy{Mode: license.LegacyOnly})
	return license.NewManager(ring, append([]license.Option{opt}, opts...)...)
}

func loadLegacyList(ring *license.KeyRing, data []byte, now time.Time) (license.RevocationProvider, error) {
	return loadLegacyListWithPolicy(ring, data, now, license.RevocationPolicy{})
}

func loadLegacyListWithPolicy(ring *license.KeyRing, data []byte, now time.Time, p license.RevocationPolicy) (license.RevocationProvider, error) {
	return license.LoadRevocationListWithSignaturePolicy(ring, data, now, p, license.SignaturePolicy{Mode: license.LegacyOnly})
}
