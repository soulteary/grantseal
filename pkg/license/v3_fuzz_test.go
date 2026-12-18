package license_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

func FuzzV3License(f *testing.F)        { fuzzV3Document(f, license.PurposeLicense) }
func FuzzV3RevocationList(f *testing.F) { fuzzV3Document(f, license.PurposeRevocation) }

// Use small selectors instead of mutating kilobytes of JSON. This keeps the
// envelope well formed and reaches the selected suite on every permitted path.
// All vectors use public keys and a fixed verification time.
func fuzzV3Document(f *testing.F, purpose string) {
	type vector struct {
		pair      interopPair
		claims    string
		signature []byte
	}
	var vectors []vector
	ring := license.NewKeyRing()
	modes := [...]license.PolicyMode{license.LegacyOnly, license.LegacyCompatible, license.RequirePostQuantum, license.RequireHybrid}
	const (
		unchanged byte = iota
		changeSignature
		shortSignature
		changeClaims
		editCount
	)
	for i, name := range []string{"ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "hybrid"} {
		p := readInteropPair(f, name)
		if err := ring.AddEncodedKey(license.KeyEntry{KeyID: p.KeyID, Enabled: true}, p.PublicKey); err != nil {
			f.Fatal(err)
		}
		doc, limit := p.License, license.MaxLicenseFileSize
		if purpose == license.PurposeRevocation {
			doc, limit = p.Revocation, license.MaxRevocationFileSize
		}
		var env license.EnvelopeV3
		if err := license.DecodeStrictJSON(doc.Envelope, &env, limit); err != nil || len(env.Signatures) != 1 {
			f.Fatalf("invalid %s fixture: %v", name, err)
		}
		sig, err := base64.URLEncoding.Strict().DecodeString(env.Signatures[0])
		if err != nil || len(sig) == 0 || doc.Canonical == "" {
			f.Fatalf("incomplete %s fixture: %v", name, err)
		}
		vectors = append(vectors, vector{p, doc.Canonical, sig})
		for j, mode := range modes {
			f.Add(byte(i), byte(j), unchanged, uint16(0), byte(0))
			if mode == license.RequirePostQuantum {
				for _, edit := range []byte{changeSignature, shortSignature, changeClaims} {
					f.Add(byte(i), byte(j), edit, uint16(0), byte(0))
				}
			}
			if mode == license.RequireHybrid && p.Algorithm == license.AlgorithmHybrid {
				// Check each component separately, including omission of Ed25519.
				boundary := uint16(len(sig) - ed25519.SignatureSize)
				f.Add(byte(i), byte(j), changeSignature, boundary-1, byte(0))
				f.Add(byte(i), byte(j), changeSignature, boundary, byte(0))
				f.Add(byte(i), byte(j), shortSignature, boundary, byte(0))
			}
		}
	}

	f.Fuzz(func(t *testing.T, index, policyIndex, edit byte, offset uint16, bit byte) {
		v := vectors[int(index)%len(vectors)]
		p := v.pair
		mode := modes[int(policyIndex)%len(modes)]
		policy := license.SignaturePolicy{Mode: mode}
		allow := mode == license.LegacyCompatible || mode == license.RequirePostQuantum ||
			(mode == license.RequireHybrid && p.Algorithm == license.AlgorithmHybrid)
		claims, sig := []byte(v.claims), v.signature
		pos := int(offset) % len(sig)
		mask := byte(1 << (bit % 8))
		edit %= editCount
		switch edit {
		case changeSignature:
			sig = bytes.Clone(sig)
			sig[pos] ^= mask
		case shortSignature:
			sig = sig[:pos]
		case changeClaims:
			claims[int(offset)%len(claims)] ^= mask
		}

		// Marshal even a truncated signature so the consumer must reject it.
		env := license.NewV3Envelope(p.Algorithm, p.KeyID, purpose, claims, sig)
		wire, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		want := allow && edit == unchanged
		if purpose == license.PurposeLicense {
			res, err := license.NewVerifier(ring).VerifyDocument(wire, p.Now, policy)
			if want {
				if err != nil || res == nil || res.KeyID != p.KeyID || string(res.Canonical) != v.claims {
					t.Fatalf("%s/%s: license round trip failed: %v", p.Algorithm, mode, err)
				}
			} else if res != nil || err == nil || license.CodeOf(err) == "" {
				t.Fatalf("%s/%s: expected license rejection, got %v", p.Algorithm, mode, err)
			}
			return
		}
		list, err := license.LoadRevocationListWithSignaturePolicy(ring, wire, p.Now, license.RevocationPolicy{}, policy)
		if want {
			if err != nil || list == nil || !list.IsRevoked(p.LicenseID) || list.IsRevoked("unlisted") {
				t.Fatalf("%s/%s: revocation round trip failed: %v", p.Algorithm, mode, err)
			}
		} else if list != nil || err == nil || license.CodeOf(err) == "" {
			t.Fatalf("%s/%s: expected list rejection, got %v", p.Algorithm, mode, err)
		}
	})
}
