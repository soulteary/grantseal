package issuer_test

import (
	"encoding/base64"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/soulteary/grantseal/v2/internal/issuer"
	"github.com/soulteary/grantseal/v2/internal/suite"
	"github.com/soulteary/grantseal/v2/pkg/license"
)

// BenchmarkLicenseSuites separates the primitives on a fixed 512-byte message
// from real document production and validation. File I/O is setup only. Batch
// metrics count complete documents even though Go times one batch per operation.
func BenchmarkLicenseSuites(b *testing.B) {
	for _, info := range license.Algorithms() {
		b.Run(info.Name, func(b *testing.B) {
			benchPrimitives(b, string(info.Algorithm))
			benchDocuments(b, info.Algorithm)
		})
	}
}

func benchPrimitives(b *testing.B, algorithm string) {
	b.Helper()
	sk, err := suite.Generate(algorithm)
	if err != nil {
		b.Fatal(err)
	}
	pk := sk.Public()
	msg := make([]byte, 512)
	sig, err := sk.Sign(msg)
	if err != nil {
		b.Fatal(err)
	}

	b.Run("Keygen", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := suite.Generate(algorithm); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(sk.Bytes())), "seed-B")
		b.ReportMetric(float64(len(pk.Bytes())), "public-B")
	})
	b.Run("Sign", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := sk.Sign(msg); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(sig)), "signature-B")
	})
	b.Run("Verify", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if err := pk.Verify(msg, sig); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func benchDocuments(b *testing.B, algorithm license.Algorithm) {
	b.Helper()
	const keyID = "k1"
	private, public, err := issuer.GenerateKeyFiles(algorithm, keyID, b.TempDir(), false)
	if err != nil {
		b.Fatal(err)
	}
	signer, err := issuer.LoadDocumentSigner(algorithm, keyID, private)
	if err != nil {
		b.Fatal(err)
	}
	ring := license.NewKeyRing()
	entry := license.KeyEntry{KeyID: keyID, Enabled: true}
	if err := ring.AddEncodedKey(entry, signer.PublicKey()); err != nil {
		b.Fatal(err)
	}

	issued := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	expires := issued.AddDate(1, 0, 0)
	clock := license.FixedClock{T: issued.Add(time.Hour)}
	policy := license.SignaturePolicy{Mode: license.LegacyCompatible}
	mgr := license.NewManager(ring, license.WithClock(clock), license.WithSignaturePolicy(policy))
	ctx := license.ValidationContext{ProductID: "acme-app"}

	const batchSize = 16
	var orders [batchSize]issuer.IssueRequest
	var docs [batchSize][]byte
	for i := range orders {
		orders[i] = issuer.IssueRequest{
			LicenseID:    fmt.Sprintf("lic_%032x", i),
			SerialNumber: fmt.Sprintf("ACME-2026-0000-0000-%04d", i),
			ProductID:    ctx.ProductID,
			CustomerID:   "cust_1",
			Edition:      license.EditionProfessional,
			LicenseType:  license.LicenseTypeSubscription,
			IssuedAt:     &issued,
			ExpiresAt:    &expires,
		}
		docs[i] = issueDocument(b, signer, orders[i])
	}

	b.Run("Validate", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if result, err := mgr.Validate(docs[0], ctx); err != nil || !result.Valid() {
				b.Fatalf("validate: %v (%s)", err, result.Code())
			}
		}
		b.ReportMetric(float64(len(docs[0])), "license-B")
		// Padded Base64URL uses four bytes per three canonical bytes.
		// Keep the same LF reserve as the issuer's output check.
		verified, err := license.NewVerifier(ring).VerifyDocument(docs[0], clock.T, policy)
		if err != nil {
			b.Fatal(err)
		}
		n := len(verified.Canonical)
		overhead := len(docs[0]) - base64.URLEncoding.EncodedLen(n)
		budget := (license.MaxLicenseFileSize - 1 - overhead) / 4 * 3
		b.ReportMetric(float64(n), "claims-B")
		b.ReportMetric(float64(budget), "max-claims-B")
		for unit, path := range map[string]string{"private-file-B": private, "public-file-B": public} {
			info, err := os.Stat(path)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportMetric(float64(info.Size()), unit)
		}
	})
	b.Run("Issue16", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			for i := range orders {
				issueDocument(b, signer, orders[i])
			}
		}
		b.ReportMetric(float64(b.N)*batchSize/b.Elapsed().Seconds(), "licenses/s")
	})
	b.Run("Validate16", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			for _, doc := range docs {
				if result, err := mgr.Validate(doc, ctx); err != nil || !result.Valid() {
					b.Fatalf("validate: %v (%s)", err, result.Code())
				}
			}
		}
		b.ReportMetric(float64(b.N)*batchSize/b.Elapsed().Seconds(), "licenses/s")
	})
}

func issueDocument(b *testing.B, signer *issuer.DocumentSigner, order issuer.IssueRequest) []byte {
	p, err := issuer.BuildPayload(order)
	if err != nil {
		b.Fatal(err)
	}
	doc, err := signer.SignLicense(p)
	if err != nil {
		b.Fatal(err)
	}
	return doc
}
