package license_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/soulteary/grantseal/v2/internal/suite"
	"github.com/soulteary/grantseal/v2/pkg/license"
)

// Exercise the public defaults on real documents, without constructing a policy.
// Loading a legacy public key into a mixed fleet must never relax those defaults.
func TestV2ModuleDefaults(t *testing.T) {
	if license.DefaultAlgorithm != license.AlgorithmMLDSA65 || license.DefaultPolicyMode != license.RequirePostQuantum {
		t.Fatal("unexpected default signing or verification suite")
	}
	ring := license.NewKeyRing()
	for _, a := range license.Algorithms() {
		p := readInteropPair(t, a.Name)
		requirePQ(t, ring.AddEncodedKey(license.KeyEntry{KeyID: p.KeyID, Enabled: true}, p.PublicKey))
	}
	for _, a := range license.Algorithms() {
		t.Run(a.Name, func(t *testing.T) {
			p := readInteropPair(t, a.Name)
			mgr := license.NewManager(ring, license.WithClock(license.FixedClock{T: p.Now}))
			ctx := license.ValidationContext{ProductID: p.ProductID}
			result, err := mgr.Validate(p.License.Envelope, ctx)
			list, lerr := license.LoadRevocationList(ring, p.Revocation.Envelope, p.Now)
			if p.Protocol == 2 {
				if result.Valid() || !errors.Is(err, license.ErrSignaturePolicy) || list != nil || !errors.Is(lerr, license.ErrSignaturePolicy) {
					t.Fatalf("legacy document was not rejected by policy: license %v, list %v", err, lerr)
				}
				if _, ok := mgr.CachedResult(); ok {
					t.Fatal("cached rejected license")
				}
				// List options alone may not enable legacy signatures.
				if _, err := license.LoadRevocationListWithPolicy(ring, p.Revocation.Envelope, p.Now, license.RevocationPolicy{AllowLegacyV1: true}); !errors.Is(err, license.ErrSignaturePolicy) {
					t.Fatal(err)
				}
				return
			}
			requirePQ(t, err)
			requirePQ(t, lerr)
			if !result.Valid() || !list.IsRevoked(p.LicenseID) {
				t.Fatal("v3 fixture mismatch")
			}
			ctx.Revocation = list
			if got, err := mgr.Validate(p.License.Envelope, ctx); got.Valid() || license.CodeOf(err) != license.CodeRevoked {
				t.Fatalf("expected revocation: %v", err)
			}
		})
	}
}

func TestHybridRotationReplacesBothComponents(t *testing.T) {
	p := readInteropPair(t, "hybrid")
	ring := trustedRing(t, p)
	entry := license.KeyEntry{KeyID: p.KeyID, Enabled: true}
	old, err := base64.URLEncoding.DecodeString(strings.Split(p.PublicKey, ":")[2])
	requirePQ(t, err)
	fresh, err := suite.Generate(string(p.Algorithm))
	requirePQ(t, err)
	next := fresh.Public().Bytes()
	n := len(next) - ed25519.PublicKeySize
	verify := func() error {
		_, err := license.NewVerifier(ring).VerifyDocument(p.License.Envelope, p.Now, license.SignaturePolicy{Mode: license.RequireHybrid})
		return err
	}
	for _, mixed := range [][]byte{bytes.Join([][]byte{next[:n], old[n:]}, nil), bytes.Join([][]byte{old[:n], next[n:]}, nil)} {
		if err := ring.AddVerificationKey(entry, p.Algorithm, mixed); license.CodeOf(err) != license.CodeMalformed {
			t.Fatalf("unexpected partial rotation result: %v", err)
		}
		requirePQ(t, verify())
	}
	requirePQ(t, ring.AddVerificationKey(entry, p.Algorithm, next))
	if err := verify(); license.CodeOf(err) != license.CodeSignatureInvalid {
		t.Fatalf("previous signature survived rotation: %v", err)
	}
	entry.Revoked = true
	requirePQ(t, ring.AddVerificationKey(entry, p.Algorithm, next))
	if err := verify(); license.CodeOf(err) != license.CodeKeyRevoked {
		t.Fatalf("could not revoke same pair: %v", err)
	}
}
