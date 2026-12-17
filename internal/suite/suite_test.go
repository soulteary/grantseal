package suite

import (
	"bytes"
	"crypto/fips140"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

func TestSuiteRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name              string
		public, seed, sig int
	}{
		{Ed25519, 32, 32, 64},
		{MLDSA44, 1312, 32, 2420},
		{MLDSA65, 1952, 32, 3309},
		{MLDSA87, 2592, 32, 4627},
		{Hybrid, 1984, 64, 3373},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b, c, ok := Sizes(tc.name)
			if !ok || a != tc.public || b != tc.seed || c != tc.sig {
				t.Fatalf("incorrect size table %d %d %d", a, b, c)
			}
			// This frozen Go cryptographic module intentionally lacks ML-DSA.
			// A composite must not proceed with just its classic component.
			if fips140.Version() == "v1.0.0" && tc.name != Ed25519 {
				raw := make([]byte, tc.seed)
				raw[0] = 1
				if _, err := Generate(tc.name); err == nil {
					t.Fatal("unavailable algorithm generated a key")
				}
				if _, err := ParsePrivate(tc.name, raw); err == nil {
					t.Fatal("unavailable algorithm accepted a private key")
				}
				if _, err := ParsePublic(tc.name, make([]byte, tc.public)); err == nil {
					t.Fatal("unavailable algorithm accepted a public key")
				}
				return
			}
			sk, err := Generate(tc.name)
			if err != nil {
				t.Fatal(err)
			}
			seed := sk.Bytes()
			pub := sk.Public().Bytes()
			if len(seed) != tc.seed || len(pub) != tc.public {
				t.Fatal("incorrect key size")
			}
			if tc.name == Hybrid && bytes.Equal(seed[:32], seed[32:]) {
				t.Fatal("shared seed")
			}
			restored, err := ParsePrivate(tc.name, seed)
			if err != nil {
				t.Fatal(err)
			}
			pk, err := ParsePublic(tc.name, pub)
			if err != nil {
				t.Fatal(err)
			}
			// Imported values must not refer to caller-owned byte slices.
			clear(seed)
			clear(pub)
			if !bytes.Equal(restored.Bytes(), sk.Bytes()) || !bytes.Equal(pk.Bytes(), restored.Public().Bytes()) {
				t.Fatal("key round trip failed")
			}
			m := []byte("signed document")
			sig, err := restored.Sign(m)
			if err != nil {
				t.Fatal(err)
			}
			if len(sig) != tc.sig {
				t.Fatal("incorrect signature size")
			}
			if err := pk.Verify(m, sig); err != nil {
				t.Fatal(err)
			}
			if err := sk.Public().Verify(m, sig); err != nil {
				t.Fatal(err)
			}
			if pk.Verify([]byte("different document"), sig) == nil {
				t.Fatal("different message accepted")
			}
			other, err := Generate(tc.name)
			if err != nil {
				t.Fatal(err)
			}
			if other.Public().Verify(m, sig) == nil {
				t.Fatal("different key accepted")
			}
			for _, idx := range []int{0, len(sig) - 1} {
				sig[idx] ^= 1
				if pk.Verify(m, sig) == nil {
					t.Fatal("changed signature accepted")
				}
				sig[idx] ^= 1
			}
			for _, offset := range []int{-1, 1} {
				if _, err := ParsePrivate(tc.name, make([]byte, tc.seed+offset)); err == nil {
					t.Fatal("invalid private key length")
				}
				if _, err := ParsePublic(tc.name, make([]byte, tc.public+offset)); err == nil {
					t.Fatal("invalid public key length")
				}
				if pk.Verify(m, make([]byte, tc.sig+offset)) == nil {
					t.Fatal("invalid signature length")
				}
			}
			if fmt.Sprintf("%v/%#v", sk, sk) != "[redacted private key]/[redacted private key]" {
				t.Fatal("missing redaction")
			}
		})
	}
}

func TestSuiteRejectsInvalidInputs(t *testing.T) {
	for _, name := range []string{"", "ed25519", "MLDSA65", "ML-DSA-88", "hybrid"} {
		if _, _, _, ok := Sizes(name); ok {
			t.Fatal("unknown suite in sizes")
		}
		if _, err := Generate(name); err == nil {
			t.Fatal("unknown suite generated")
		}
		if _, err := ParsePrivate(name, make([]byte, 32)); err == nil {
			t.Fatal("unknown suite private key parsed")
		}
		if _, err := ParsePublic(name, make([]byte, 32)); err == nil {
			t.Fatal("unknown suite public key parsed")
		}
	}
	if _, err := ParsePrivate(Hybrid, make([]byte, 64)); err == nil {
		t.Fatal("identical component seeds accepted")
	}
	for _, sk := range []*PrivateKey{nil, {}} {
		if sk.Public() != nil || len(sk.Bytes()) != 0 {
			t.Fatal("empty key exported")
		}
		if _, err := sk.Sign(nil); err == nil {
			t.Fatal("empty key signed")
		}
	}
	for _, pk := range []*PublicKey{nil, {}} {
		if pk.Verify(nil, nil) == nil || len(pk.Bytes()) != 0 {
			t.Fatal("empty verification key accepted")
		}
	}
}

// RFC 8032 section 7.1, test 1, public values only.
func TestRFC8032(t *testing.T) {
	raw, err := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ParsePublic(Ed25519, raw)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := hex.DecodeString("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
		"5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
	if err != nil {
		t.Fatal(err)
	}
	if err := pk.Verify(nil, sig); err != nil {
		t.Fatal(err)
	}
}

// RFC 10073 Appendix E (also lamps-wg/draft-composite-sigs f0627ab,
// src/testvectors.json). Only public, empty-context cases are retained.
func TestRFC10073AppendixE(t *testing.T) {
	data, err := os.ReadFile("testdata/rfc10073.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		M     []byte `json:"m"`
		Tests []struct {
			ID string `json:"tcId"`
			PK []byte `json:"pk"`
			S  []byte `json:"s"`
		} `json:"tests"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	algorithms := []string{MLDSA44, MLDSA65, MLDSA87, Hybrid}
	if len(vectors.Tests) != len(algorithms) {
		t.Fatal("incomplete test vectors")
	}
	for i, alg := range algorithms {
		t.Run(alg, func(t *testing.T) {
			v := vectors.Tests[i]
			if v.ID != "id-"+alg {
				t.Fatal("wrong test case")
			}
			pk, err := ParsePublic(alg, v.PK)
			if fips140.Version() == "v1.0.0" {
				if err == nil {
					t.Fatal("unavailable algorithm accepted a public key")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := pk.Verify(vectors.M, v.S); err != nil {
				t.Fatal(err)
			}
			if alg != Hybrid {
				return
			}
			for _, s := range [][]byte{nil, v.S[:3309], v.S[3309:], append(bytes.Clone(v.S[3309:]), v.S[:3309]...)} {
				if pk.Verify(vectors.M, s) == nil {
					t.Fatal("incomplete or reordered signature accepted")
				}
			}
		})
	}
}
