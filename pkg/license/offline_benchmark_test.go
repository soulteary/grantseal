package license_test

import (
	"crypto/rand"
	"testing"
	"time"

	"github.com/soulteary/grantseal/v2/internal/issuer"
	"github.com/soulteary/grantseal/v2/pkg/license"
)

// BenchmarkOffline uses the historical v2 claims and a fixed verification
// time. Setup creates new keys in memory and signs a separate benchmark list
// revoking one unrelated ID. Validation and migration reuse the verified
// list. LoadList measures list verification separately, without a state store.
func BenchmarkOffline(b *testing.B) {
	old := readInteropPair(b, "ed25519")
	ctx := license.ValidationContext{ProductID: old.ProductID}
	clock := license.WithClock(license.FixedClock{T: old.Now})
	for _, suite := range license.Algorithms() {
		if suite.Algorithm != license.AlgorithmEd25519 && suite.Algorithm != license.AlgorithmMLDSA65 && suite.Algorithm != license.AlgorithmHybrid {
			continue
		}
		b.Run(suite.Name, func(b *testing.B) {
			ring := license.NewKeyRing()
			if err := ring.AddEncodedKey(license.KeyEntry{KeyID: old.KeyID, Enabled: true}, old.PublicKey); err != nil {
				b.Fatal(err)
			}
			policy := license.SignaturePolicy{Mode: license.LegacyOnly}
			doc := old.License.Envelope
			plain := license.NewManager(ring, clock, license.WithSignaturePolicy(policy))
			if suite.Algorithm != license.AlgorithmEd25519 {
				p, err := plain.Inspect(doc)
				if err != nil {
					b.Fatal(err)
				}
				doc, err = offlineBenchSigner(b, suite, ring, "bench-next").SignLicense(p)
				if err != nil {
					b.Fatal(err)
				}
				policy.Mode = license.RequirePostQuantum
				if suite.Algorithm == license.AlgorithmHybrid {
					policy.Mode = license.RequireHybrid
				}
				plain = license.NewManager(ring, clock, license.WithSignaturePolicy(policy))
			}

			keys := license.NewKeyRing()
			list, err := offlineBenchSigner(b, suite, keys, "bench-list").SignRevocations(issuer.RevocationListOptions{
				ListID: "bench", Sequence: 4, IssuedAt: old.Now.Add(-time.Hour),
				ExpiresAt: old.Now.Add(time.Hour), RevokedIDs: []string{"unrelated"},
			})
			if err != nil {
				b.Fatal(err)
			}
			rp := license.RevocationPolicy{}.WithList("bench", 4)
			load := func() (license.RevocationProvider, error) {
				return license.LoadRevocationListWithSignaturePolicy(keys, list, old.Now, rp, policy)
			}
			provider, err := load()
			if err != nil {
				b.Fatal(err)
			}
			strict := license.NewManager(ring, clock, license.WithSignaturePolicy(policy),
				license.WithRevocation(provider), license.WithRequiredRevocation("bench", 4))

			b.Run("LoadList", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if provider, err := load(); err != nil || provider == nil {
						b.Fatalf("load: %v", err)
					}
				}
			})
			validate := func(m *license.Manager) func(*testing.B) {
				return func(b *testing.B) {
					b.ReportAllocs()
					for b.Loop() {
						if r, err := m.Validate(doc, ctx); err != nil || !r.Valid() {
							b.Fatalf("validate: %v", err)
						}
					}
				}
			}
			b.Run("Validate", validate(plain))
			b.Run("ValidateRequiredList", validate(strict))
			if suite.Algorithm != license.AlgorithmEd25519 {
				b.Run("CheckMigration", func(b *testing.B) {
					b.ReportAllocs()
					for b.Loop() {
						if r, err := strict.CheckMigration(old.License.Envelope, doc, ctx); err != nil || r.LicenseID != old.LicenseID {
							b.Fatalf("migration: %v", err)
						}
					}
				})
			}
		})
	}
}

func offlineBenchSigner(b *testing.B, suite license.AlgorithmInfo, ring *license.KeyRing, id string) *issuer.DocumentSigner {
	b.Helper()
	seed := make([]byte, suite.PrivateKeySize)
	if _, err := rand.Read(seed); err != nil {
		b.Fatal(err)
	}
	s, err := issuer.NewDocumentSigner(suite.Algorithm, id, seed)
	if err != nil {
		b.Fatal(err)
	}
	if err := ring.AddEncodedKey(license.KeyEntry{KeyID: id, Enabled: true}, s.PublicKey()); err != nil {
		b.Fatal(err)
	}
	return s
}

func BenchmarkParseSignaturePolicyJSON(b *testing.B) {
	raw := []byte(`{"mode":"require-post-quantum","min_protocol_version":3,"allowed_algorithms":["ml-dsa-65","hybrid"],"retire_at":{"ed25519":"2030-01-01T00:00:00Z"}}`)
	b.ReportAllocs()
	for b.Loop() {
		if p, err := license.ParseSignaturePolicyJSON(raw); err != nil || p.Mode != license.RequirePostQuantum {
			b.Fatalf("policy: %v", err)
		}
	}
}
