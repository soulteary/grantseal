package license_test

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

func TestVerifyFile(t *testing.T) {
	signer, pub := testKeyPair(t, "k1")
	req := baseRequest()
	req.LicenseID = "lic_demo"
	req.Features = []string{"export"}
	req.VersionConstraint.MinVersion = "1.0.0"
	req.DeviceBinding = license.DeviceBinding{Mode: license.DeviceModeSingle, DeviceIDs: []string{devFPA}}
	path := filepath.Join(t.TempDir(), "customer.lic")
	if err := os.WriteFile(path, issueBytes(t, signer, req), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := license.Config{
		ProductID: req.ProductID, Version: "1.2.0",
		KeyID: "k1", PublicKey: base64.URLEncoding.EncodeToString(pub),
		DeviceFingerprint: devFPA,
		EditionFeatures:   map[license.Edition][]string{req.Edition: {"motion"}},
	}
	if got, err := license.VerifyFile(path, cfg); got.Valid() || license.CodeOf(err) != license.CodeSignaturePolicy {
		t.Fatalf("default accepted historical file or returned wrong status: %v", err)
	}
	legacy := license.SignaturePolicy{Mode: license.LegacyOnly}
	res, err := license.VerifyFileWithPolicy(path, cfg, legacy)
	if err != nil || !res.Valid() || res.LicenseID() != req.LicenseID || !slices.Equal(res.Features(), []string{"export", "motion"}) {
		t.Fatalf("VerifyFile: code=%v id=%q features=%v err=%v", res.Code(), res.LicenseID(), res.Features(), err)
	}
	if res, err := license.VerifyFile(path+".missing", cfg); license.CodeOf(err) != license.CodeFileNotFound || res.Valid() {
		t.Fatalf("missing license: code=%v err=%v", res.Code(), err)
	}
	cases := []struct {
		name string
		edit func(*license.Config)
		want license.Code
	}{
		{"missing key ID", func(c *license.Config) { c.KeyID = "" }, license.CodeMalformed},
		{"unknown key", func(c *license.Config) { c.KeyID = "k2" }, license.CodeKeyUnknown},
		{"bad public key", func(c *license.Config) { c.PublicKey = "?" }, license.CodeMalformed},
		{"missing product", func(c *license.Config) { c.ProductID = "" }, license.CodeProductRequired},
		{"wrong product", func(c *license.Config) { c.ProductID = "other" }, license.CodeProductMismatch},
		{"missing version", func(c *license.Config) { c.Version = "" }, license.CodeVersionUnsupported},
		{"wrong device", func(c *license.Config) { c.DeviceFingerprint = devFPB }, license.CodeDeviceMismatch},
		{"revoked", func(c *license.Config) { c.Revocation = license.NewStaticRevocation(req.LicenseID) }, license.CodeRevoked},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := cfg
			tc.edit(&bad)
			res, err := license.VerifyFileWithPolicy(path, bad, legacy)
			if license.CodeOf(err) != tc.want || res.Code() != tc.want || res.Valid() || len(res.Features()) != 0 {
				t.Fatalf("want %v, got code=%v features=%v err=%v", tc.want, res.Code(), res.Features(), err)
			}
		})
	}
}

func TestWithEditionFeatures(t *testing.T) {
	signer, pub := testKeyPair(t, "k1")
	ring := ringWith(t, "k1", pub)
	req := baseRequest()
	req.Features = []string{"export", "export"}
	data := issueBytes(t, signer, req)
	ctx := license.ValidationContext{ProductID: req.ProductID}

	// Snapshot both the map and slice at option creation, before manager construction.
	names := []string{"motion", "", "export", "motion"}
	source := map[license.Edition][]string{req.Edition: names}
	option := license.WithEditionFeatures(source)
	names[0] = "changed"
	source[req.Edition] = []string{"other"}
	other := license.WithEditionFeatures(map[license.Edition][]string{license.EditionBasic: {"basic-only"}})
	empty := license.WithEditionFeatures(map[license.Edition][]string{req.Edition: {}})
	clear := license.WithEditionFeatures(map[license.Edition][]string{req.Edition: nil})
	defaults := []string{"api", "core", "export", "reports", "sso"}
	if got := license.EffectiveFeatures(&license.Payload{Edition: req.Edition, Features: req.Features}); !slices.Equal(got, defaults) {
		t.Fatalf("default effective features = %v", got)
	}
	cases := []struct {
		name string
		opts []license.Option
		want []string
	}{
		{"empty slice", []license.Option{option, empty}, []string{"export"}},
		{"nil slice", []license.Option{option, clear}, []string{"export"}},
		{"reuse option", []license.Option{option}, []string{"export", "motion"}},
		{"merge editions", []license.Option{option, other}, []string{"export", "motion"}},
		{"omitted edition", []license.Option{other}, defaults},
		{"nil map", []license.Option{license.WithEditionFeatures(nil)}, defaults},
		{"independent default manager", nil, defaults},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mgr := legacyManager(ring, tc.opts...)
			res, err := mgr.Validate(data, ctx)
			if err != nil || !slices.Equal(res.Features(), tc.want) {
				t.Fatalf("want %v, got %v, err=%v", tc.want, res.Features(), err)
			}
			if res.RequireFeature("export") != nil || res.HasFeature("api") != slices.Contains(tc.want, "api") {
				t.Fatalf("unexpected feature checks for %v", tc.want)
			}
			cached, ok := mgr.CachedResult()
			if !ok || !slices.Equal(cached.Features(), tc.want) {
				t.Fatalf("cached features mismatch: %v", cached.Features())
			}
		})
	}
}
