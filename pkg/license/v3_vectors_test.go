package license_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

// Verification-only fixtures. The historical pair was issued by the v1.3.0
// CLI (commit in the fixture). SignLicense and SignRevocations produced each
// v3 pair with a fresh key and the same business terms. No seeds are needed
// to run these checks. Never regenerate the historical pair with a new CLI.
type interopPair struct {
	Origin     string            `json:"origin"`
	Protocol   int               `json:"protocol_version"`
	Algorithm  license.Algorithm `json:"algorithm"`
	KeyID      string            `json:"key_id"`
	PublicKey  string            `json:"public_key"`
	Now        time.Time         `json:"verification_time"`
	ProductID  string            `json:"product_id"`
	LicenseID  string            `json:"license_id"`
	Expected   license.Code      `json:"expected_code"`
	WithList   license.Code      `json:"expected_code_with_revocation"`
	License    interopDocument   `json:"license"`
	Revocation interopDocument   `json:"revocation"`
}

type interopDocument struct {
	Envelope  json.RawMessage `json:"envelope"`
	Canonical string          `json:"canonical_utf8"`
	Input     string          `json:"signing_input_b64url"`
}

func readInteropPair(t testing.TB, name string) interopPair {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "v3", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var pair interopPair
	if err := license.DecodeStrictJSON(data, &pair, license.MaxLicenseFileSize); err != nil {
		t.Fatal(err)
	}
	if pair.Origin == "" || pair.Now.IsZero() || pair.Expected != license.CodeOK || pair.WithList != license.CodeRevoked {
		t.Fatal("missing provenance, verification time or expected outcomes")
	}
	return pair
}

// Compare the recorded message with both the independent wire definition
// and the signing API. Even a coordinated change to signer and verifier must
// not change the input a foreign implementation sees.
func (d interopDocument) checkInput(t *testing.T, p interopPair, purpose string) {
	t.Helper()
	expected := base64.URLEncoding.EncodeToString([]byte(d.Canonical))
	var got []byte
	var prefix string
	if p.Protocol == 2 {
		prefix = "grantseal/" + purpose + "/v2\x00"
		if purpose == license.PurposeLicense {
			got = license.LicenseSigningInput([]byte(d.Canonical))
		} else {
			got = license.RevocationSigningInput([]byte(d.Canonical))
		}
		var env license.Envelope
		if err := license.DecodeStrictJSON(d.Envelope, &env, license.MaxLicenseFileSize); err != nil {
			t.Fatal(err)
		}
		if env.KeyID != p.KeyID || env.Algorithm != p.Algorithm || env.Payload != expected {
			t.Fatal("v2 envelope mismatch")
		}
	} else {
		prefix = "grantseal/" + purpose + "/v3\x00" + string(p.Algorithm) + "\x00" + p.KeyID + "\x00"
		var env license.EnvelopeV3
		if err := license.DecodeStrictJSON(d.Envelope, &env, license.MaxLicenseFileSize); err != nil {
			t.Fatal(err)
		}
		if env.ProtocolVersion != p.Protocol || env.KeyID != p.KeyID || env.Algorithm != p.Algorithm || env.Purpose != purpose || env.Payload != expected {
			t.Fatal("v3 envelope mismatch")
		}
		var err error
		got, err = env.SigningInput()
		if err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(got, []byte(prefix+d.Canonical)) || base64.URLEncoding.EncodeToString(got) != d.Input {
		t.Fatalf("%s signing input changed", purpose)
	}
}

func TestPostQuantumInteropVectors(t *testing.T) {
	history := readInteropPair(t, "ed25519")
	// A client in transition can load the entire fleet into one key ring.
	ring := license.NewKeyRing()
	for _, alg := range license.Algorithms() {
		t.Run(alg.Name, func(t *testing.T) {
			p := readInteropPair(t, alg.Name)
			if p.Algorithm != alg.Algorithm || p.Protocol != alg.ProtocolVersion {
				t.Fatal("wrong algorithm or protocol")
			}
			if err := ring.AddEncodedKey(license.KeyEntry{KeyID: p.KeyID, Enabled: true}, p.PublicKey); err != nil {
				t.Fatal(err)
			}
			p.License.checkInput(t, p, license.PurposeLicense)
			p.Revocation.checkInput(t, p, license.PurposeRevocation)
			if strings.Replace(history.License.Canonical, history.KeyID, p.KeyID, 1) != p.License.Canonical ||
				strings.Replace(history.Revocation.Canonical, history.KeyID, p.KeyID, 1) != p.Revocation.Canonical {
				t.Fatal("business claims drifted between v2 and v3")
			}
			checkInteropPolicy(t, ring, p)
		})
	}
}

func checkInteropPolicy(t *testing.T, ring *license.KeyRing, p interopPair) {
	t.Helper()
	for _, tc := range []struct {
		mode  license.PolicyMode
		allow bool
	}{
		{license.LegacyCompatible, true},
		{license.LegacyOnly, p.Protocol == 2},
		{license.RequirePostQuantum, p.Protocol == 3},
		{license.RequireHybrid, p.Algorithm == license.AlgorithmHybrid},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			policy := license.SignaturePolicy{Mode: tc.mode}
			vr, verr := license.NewVerifier(ring).VerifyDocument(p.License.Envelope, p.Now, policy)
			list, lerr := license.LoadRevocationListWithSignaturePolicy(ring, p.Revocation.Envelope, p.Now, license.RevocationPolicy{}, policy)
			if !tc.allow {
				if verr == nil || vr != nil || lerr == nil || list != nil {
					t.Fatal("policy accepted a disallowed license or revocation list")
				}
				return
			}
			if verr != nil || lerr != nil {
				t.Fatalf("license: %v, revocation: %v", verr, lerr)
			}
			if vr.KeyID != p.KeyID || vr.Payload.LicenseID != p.LicenseID || string(vr.Canonical) != p.License.Canonical || !list.IsRevoked(p.LicenseID) {
				t.Fatal("unexpected verified payload or revoked IDs")
			}
			manager := license.NewManager(ring, license.WithClock(license.FixedClock{T: p.Now}), license.WithSignaturePolicy(policy))
			ctx := license.ValidationContext{ProductID: p.ProductID}
			res, err := manager.Validate(p.License.Envelope, ctx)
			if err != nil || !res.Valid() || res.Code() != p.Expected {
				t.Fatalf("without list: %s %v", res.Code(), err)
			}
			ctx.Revocation = list
			res, err = manager.Validate(p.License.Envelope, ctx)
			if err == nil || res.Valid() || res.Code() != p.WithList || license.CodeOf(err) != p.WithList {
				t.Fatalf("with list: %s %v", res.Code(), err)
			}
		})
	}
}
