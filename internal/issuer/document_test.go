package issuer

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

func documentFixture(t *testing.T) (*license.Payload, RevocationListOptions) {
	t.Helper()
	now := time.Date(2026, time.December, 17, 0, 0, 0, 0, time.UTC)
	p, err := BuildPayload(IssueRequest{
		LicenseID: "L1", SerialNumber: "A1", CustomerID: "buyer", ProductID: "device",
		Edition: license.EditionBasic, LicenseType: license.LicenseTypeLifetime,
		IssuedAt: &now,
	})
	if err != nil {
		t.Fatal(err)
	}
	p.KeyID = "k1"
	list := RevocationListOptions{
		ListID: "all", Sequence: 1, RevokedIDs: []string{"L1", "L1", ""},
		IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	return p, list
}

func TestDocumentFilesAndSignatures(t *testing.T) {
	for _, info := range license.Algorithms() {
		t.Run(info.Name, func(t *testing.T) {
			dir := t.TempDir()
			alg := info.Algorithm
			priv, pub, err := GenerateKeyFiles(alg, "k1", dir, false)
			if err != nil {
				t.Fatal(err)
			}
			fi, err := os.Stat(priv)
			if err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
				t.Fatalf("private file permissions: %v", err)
			}
			if _, _, err := GenerateKeyFiles(alg, "k1", dir, false); err == nil {
				t.Fatal("unexpected overwrite")
			}
			s, err := LoadDocumentSigner(alg, "k1", priv)
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(pub)
			if err != nil || string(data) != s.PublicKey()+"\n" || s.Algorithm() != alg || s.KeyID() != "k1" {
				t.Fatalf("public file or signer metadata mismatch: %v", err)
			}
			ring := license.NewKeyRing()
			if err := ring.AddEncodedKey(license.KeyEntry{KeyID: s.KeyID(), Enabled: true}, s.PublicKey()); err != nil {
				t.Fatal(err)
			}
			policy := license.SignaturePolicy{Mode: license.RequirePostQuantum}
			switch alg {
			case license.AlgorithmEd25519:
				policy.Mode = license.LegacyOnly
			case license.AlgorithmHybrid:
				policy.Mode = license.RequireHybrid
			}
			p, list := documentFixture(t)
			if err := CheckLicenseSize(p, alg); err != nil {
				t.Fatal(err)
			}
			p.KeyID = "original"
			doc, err := s.SignLicense(p)
			if err != nil || p.KeyID != "original" || bytes.HasSuffix(doc, []byte("\n")) {
				t.Fatalf("wrong license output or mutation of original: %v", err)
			}
			ctx := license.ValidationContext{ProductID: p.ProductID}
			m := license.NewManager(ring, license.WithClock(license.FixedClock{T: p.IssuedAt}), license.WithSignaturePolicy(policy))
			if result, err := m.Validate(doc, ctx); err != nil || !result.Valid() {
				t.Fatalf("license round trip: %v", err)
			}
			rev, err := s.SignRevocations(list)
			if err != nil {
				t.Fatal(err)
			}
			ctx.Revocation, err = license.LoadRevocationListWithSignaturePolicy(ring, rev, p.IssuedAt, license.RevocationPolicy{}, policy)
			if err != nil || !ctx.Revocation.IsRevoked("L1") || ctx.Revocation.IsRevoked("L2") {
				t.Fatalf("revocation round trip: %v", err)
			}
			if result, err := m.Validate(doc, ctx); !errors.Is(err, license.ErrRevoked) || result.Valid() {
				t.Fatalf("revocation not enforced: %v", err)
			}
			if _, err := s.SignRevocations(RevocationListOptions{}); err == nil {
				t.Fatal("accepted invalid list")
			}
			p.ProductID = ""
			if _, err := s.SignLicense(p); err == nil {
				t.Fatal("accepted invalid claims")
			}
			if _, _, err := GenerateKeyFiles(alg, "k1", dir, true); err != nil {
				t.Fatal(err)
			}
			rotated, err := LoadDocumentSigner(alg, "k1", priv)
			if err != nil || rotated.PublicKey() == s.PublicKey() {
				t.Fatalf("regeneration failed: %v", err)
			}
		})
	}
}

func TestDocumentV2BytesUnchanged(t *testing.T) {
	p, opts := documentFixture(t)
	kp, err := GenerateKeyPair(p.KeyID)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := NewSigner(p.KeyID, kp.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewDocumentSigner(license.AlgorithmEd25519, p.KeyID, kp.PrivateKey.Seed())
	if err != nil {
		t.Fatal(err)
	}
	env, err := legacy.SignPayload(p)
	if err != nil {
		t.Fatal(err)
	}
	want, err := env.MarshalJSONIndent()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.SignLicense(p); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("legacy license changed: %v", err)
	}
	rev, err := BuildRevocationListV2(legacy, opts)
	if err != nil {
		t.Fatal(err)
	}
	want, err = json.MarshalIndent(rev, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.SignRevocations(opts); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("legacy revocation changed: %v", err)
	}
}

func TestDocumentKeyRejectsConfusion(t *testing.T) {
	dir := t.TempDir()
	const alg = license.AlgorithmMLDSA65
	priv, _, err := GenerateKeyFiles(alg, "key", dir, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, other := range []license.Algorithm{license.AlgorithmEd25519, license.AlgorithmMLDSA44, license.AlgorithmMLDSA87, license.AlgorithmHybrid, "unknown", ""} {
		if _, err := LoadDocumentSigner(other, "key", priv); err == nil {
			t.Fatalf("accepted wrong private key type %q", other)
		}
	}
	for _, id := range []string{"", "../elsewhere", "nested/key", "not valid"} {
		if _, _, err := GenerateKeyFiles(alg, id, dir, false); err == nil {
			t.Fatal("accepted invalid key ID")
		}
	}
	if _, _, err := GenerateKeyFiles("", "key", dir, false); !errors.Is(err, license.ErrUnsupportedAlgorithm) {
		t.Fatalf("unrecognized algorithm: %v", err)
	}
	if _, _, err := GenerateKeyFiles(license.AlgorithmEd25519, "", dir, false); err == nil {
		t.Fatal("accepted empty legacy ID")
	}
	if _, err := LoadDocumentSigner(alg, "key", filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing private key")
	}
	if _, err := NewDocumentSigner(license.AlgorithmEd25519, "", make([]byte, ed25519.SeedSize)); err == nil {
		t.Fatal("empty legacy ID")
	}
	for _, a := range []license.Algorithm{alg, license.AlgorithmEd25519, "unknown"} {
		if _, err := NewDocumentSigner(a, "key", []byte{1}); err == nil {
			t.Fatal("accepted invalid raw seed")
		}
	}
	key, err := os.ReadFile(priv)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSuffix(string(key), "\n")
	prefix, raw, found := strings.Cut(line, ":"+string(alg)+":")
	if !found || prefix != "grantseal-private-v3" {
		t.Fatal("missing private tag")
	}
	prefix += ":" + string(alg) + ":"
	for _, bad := range []string{raw, prefix + raw[:4], prefix + "!" + raw, line + " ", line + "\n\n", prefix + raw[:4] + "\n" + raw[4:], line + "\r", strings.Repeat("X", maxPrivateKeyFileSize+1)} {
		if err := os.WriteFile(priv, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadDocumentSigner(alg, "key", priv); err == nil || strings.Contains(err.Error(), raw) {
			t.Fatal("malformed private key accepted or private bytes leaked")
		}
	}
	if err := os.WriteFile(priv, []byte(line+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDocumentSigner(alg, "key", priv); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(priv, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadDocumentSigner(alg, "key", priv); err == nil {
			t.Fatal("accepted permissive mode")
		}
	}
	kp, err := GenerateKeyPair("legacy")
	if err != nil {
		t.Fatal(err)
	}
	kp.PrivateKey[ed25519.SeedSize] ^= 1
	if _, err := DecodePrivateKey(base64.URLEncoding.EncodeToString(kp.PrivateKey)); err == nil {
		t.Fatal("accepted inconsistent legacy public half")
	}
}

func TestDocumentSigningBounds(t *testing.T) {
	p, opts := documentFixture(t)
	for _, s := range []*DocumentSigner{nil, {}} {
		if s.Algorithm() != "" || s.KeyID() != "" || s.PublicKey() != "" {
			t.Fatal("empty signer exposed key information")
		}
		if _, err := s.SignLicense(p); err == nil {
			t.Fatal("empty signer created a license")
		}
		if _, err := s.SignRevocations(opts); err == nil {
			t.Fatal("empty signer created a list")
		}
	}
	if err := CheckLicenseSize(p, "unknown"); !errors.Is(err, license.ErrUnsupportedAlgorithm) {
		t.Fatalf("unknown algorithm: %v", err)
	}
	if err := CheckLicenseSize(nil, license.AlgorithmMLDSA44); err == nil {
		t.Fatal("nil claims accepted")
	}
	const alg = license.AlgorithmMLDSA87
	priv, _, err := GenerateKeyFiles(alg, "k1", t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	s, err := LoadDocumentSigner(alg, "k1", priv)
	if err != nil {
		t.Fatal(err)
	}
	p.SchemaVersion = 0
	if _, err := s.SignLicense(p); err != nil {
		t.Fatal(err)
	}
	if p.SchemaVersion != 0 {
		t.Fatal("modified input claims")
	}
	p.SchemaVersion = license.LicenseSchemaVersion
	p.Metadata = map[string]string{}
	for i := range 44 {
		p.Metadata[fmt.Sprint(i)] = strings.Repeat("x", license.MaxMetadataValLen)
	}
	if err := CheckLicenseSize(p, license.AlgorithmEd25519); err != nil {
		t.Fatalf("legacy envelope must still fit: %v", err)
	}
	if err := CheckLicenseSize(p, alg); !errors.Is(err, license.ErrFileTooLarge) {
		t.Fatalf("larger v3 signature not accounted for: %v", err)
	}
	if _, err := s.SignLicense(p); !errors.Is(err, license.ErrFileTooLarge) {
		t.Fatalf("preflight and signer disagree: %v", err)
	}
	for i := 44; i < 50; i++ {
		p.Metadata[fmt.Sprint(i)] = strings.Repeat("x", license.MaxMetadataValLen)
	}
	if err := CheckLicenseSize(p, license.AlgorithmEd25519); !errors.Is(err, license.ErrFileTooLarge) {
		t.Fatalf("oversized v2 not rejected: %v", err)
	}
	opts.RevokedIDs = make([]string, license.MaxRevokedIDs+1)
	for i := range opts.RevokedIDs {
		opts.RevokedIDs[i] = fmt.Sprint(i)
	}
	if _, err := s.SignRevocations(opts); !errors.Is(err, license.ErrFileTooLarge) {
		t.Fatalf("over-cap list: %v", err)
	}
}

func TestIssuerDiagnosticsExcludePrivateKeys(t *testing.T) {
	kp, err := GenerateKeyPair("k1")
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewDocumentSigner(license.AlgorithmEd25519, "k1", kp.PrivateKey.Seed())
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []any{kp, s, s.legacy} {
		if !strings.Contains(fmt.Sprintf("%+v", v), "redacted") || !strings.Contains(fmt.Sprintf("%#v", v), "redacted") {
			t.Fatal("issuer object is not redacted")
		}
		data, err := json.Marshal(v)
		if err != nil || bytes.Contains(data, []byte("PrivateKey")) || bytes.Contains(data, []byte(base64.StdEncoding.EncodeToString(kp.PrivateKey))) {
			t.Fatal("issuer object serialized a private field")
		}
	}
}
