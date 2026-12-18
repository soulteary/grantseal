package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/soulteary/grantseal/v2/internal/issuer"
	"github.com/soulteary/grantseal/v2/pkg/license"
)

// An expired subscription with all optional entitlements and an intentionally
// empty serial, which v2 permits.
func expiredSubscription() license.Payload {
	issued := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	activation, expiry := issued.Add(time.Hour), issued.AddDate(1, 0, 0)
	return license.Payload{
		SchemaVersion: license.LicenseSchemaVersion, KeyID: "k1",
		LicenseID: "lic_original", ProductID: "app",
		CustomerID: "customer", CustomerName: "Example Inc.",
		LicenseType: license.LicenseTypeSubscription, Edition: license.EditionProfessional,
		IssuedAt: issued, NotBefore: &activation, ExpiresAt: &expiry, GracePeriodDays: 7,
		Features: []string{"export"}, Limits: map[string]int64{"seats": 50},
		DeviceBinding: license.DeviceBinding{
			Mode: license.DeviceModeSingle, DeviceIDs: []string{"opaque:acme:device-1"},
		},
		VersionConstraint: license.VersionConstraint{MinVersion: "1.0.0", MaxVersion: "2.0.0"},
		Metadata:          map[string]string{"order": "order-123"},
	}
}

func writeSignedFixture(t *testing.T, keyPath string, p license.Payload) string {
	t.Helper()
	priv, err := issuer.LoadPrivateKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := issuer.NewSigner(p.KeyID, priv)
	if err != nil {
		t.Fatal(err)
	}
	env, err := signer.SignPayload(&p)
	if err != nil {
		t.Fatal(err)
	}
	data, err := env.MarshalJSONIndent()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "source.lic")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRenewExpiredSubscription(t *testing.T) {
	dir, key, pub := legacyTestKeyPair(t, "k1")
	_, newKey, newPub := legacyTestKeyPair(t, "k2")
	want := expiredSubscription()
	old := writeSignedFixture(t, key, want)
	out := filepath.Join(dir, "renewed.lic")
	args := []string{
		"renew", "-algorithm", "ed25519", "-policy", "legacy-only", "-license", old, "-pubkey", pub, "-key", newKey,
		"-key-id", "k2", "-expires-at", "2999-01-01T08:00:00+08:00", "-out", out,
	}
	before := timeNow()
	if stdout, stderr, code := runCLI(args...); code != 0 || stdout != "" {
		t.Fatalf("renew: %d %q %q", code, stdout, stderr)
	}
	verified, _, err := readVerifiedDocument(out, newPub, "k2", license.SignaturePolicy{Mode: license.LegacyOnly})
	if err != nil {
		t.Fatal(err)
	}
	got := verified.Payload
	if got.IssuedAt.Before(before) || got.IssuedAt.After(timeNow()) {
		t.Fatalf("wrong issuance time %v", got.IssuedAt)
	}
	exp := time.Date(2999, 1, 1, 0, 0, 0, 0, time.UTC)
	want.KeyID, want.IssuedAt, want.NotBefore, want.ExpiresAt = "k2", got.IssuedAt, nil, &exp
	if !reflect.DeepEqual(got, &want) {
		t.Fatalf("renewal changed additional fields: %+v", got)
	}
	if _, stderr, code := runCLI("verify", "-policy", "legacy-only", "-license", out, "-pubkey", newPub,
		"-product", "app", "-device", "opaque:acme:device-1", "-version", "1.2.0"); code != 0 {
		t.Fatalf("verify renewal: %s", stderr)
	}
	if _, stderr, code := runCLI(args...); code != 1 || !strings.Contains(stderr, "already exists") {
		t.Fatalf("no overwrite: %d %s", code, stderr)
	}
	if _, stderr, code := runCLI(append(args, "-force")...); code != 0 {
		t.Fatalf("forced renewal: %s", stderr)
	}
}

func TestRenewSelectionAndTimes(t *testing.T) {
	now := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	exp := now.AddDate(2, 0, 0)
	p := expiredSubscription()
	next, err := renewSubscription(p, "k2", exp, now)
	if err != nil || next.NotBefore != nil || p.NotBefore == nil || p.KeyID != "k1" {
		t.Fatalf("old activation or source mutated: %+v %v", next, err)
	}
	start, end := now.Add(time.Hour), now.AddDate(1, 0, 0)
	p.NotBefore, p.ExpiresAt, p.SerialNumber = &start, &end, "SN-1"
	next, err = renewSubscription(p, "k1", exp, now)
	if err != nil || next.NotBefore == nil || !next.NotBefore.Equal(start) || next.SerialNumber != "SN-1" {
		t.Fatalf("scheduled subscription: %+v %v", next, err)
	}
	for _, tt := range []struct {
		name   string
		change func(*license.Payload)
		until  time.Time
	}{
		{"expired new date", func(p *license.Payload) { *p = expiredSubscription() }, now},
		{"same expiry", func(*license.Payload) {}, end},
		{"shorter", func(*license.Payload) {}, start},
		{"lifetime", func(p *license.Payload) { p.LicenseType, p.ExpiresAt = license.LicenseTypeLifetime, nil }, exp},
		{"trial", func(p *license.Payload) { p.LicenseType = license.LicenseTypeTrial }, exp},
		{"future issuance", func(p *license.Payload) { p.IssuedAt = start }, exp},
		{"missing expiry", func(p *license.Payload) { p.ExpiresAt = nil }, exp},
		{"invalid version", func(p *license.Payload) { p.VersionConstraint.MinVersion = "4.0.0" }, exp},
	} {
		t.Run(tt.name, func(t *testing.T) {
			input := p
			tt.change(&input)
			if _, err := renewSubscription(input, "k2", tt.until, now); err == nil {
				t.Fatal("expected renewal rejection")
			}
		})
	}
}

func TestRenewFailures(t *testing.T) {
	dir, key, pub := legacyTestKeyPair(t, "k1")
	_, _, wrongPub := legacyTestKeyPair(t, "other")
	old := writeSignedFixture(t, key, expiredSubscription())
	out := filepath.Join(dir, "renewed.lic")
	args := []string{
		"renew", "-algorithm", "ed25519", "-policy", "legacy-only", "-license", old, "-pubkey", pub, "-key", key,
		"-key-id", "k1", "-expires-at", "2999-01-01T00:00:00Z", "-out", out,
	}
	for _, tt := range []struct {
		flags []string
		code  int
	}{
		{[]string{"-unknown"}, 2},
		{[]string{"-out", ""}, 2},
		{[]string{"-key-id", " "}, 2},
		{[]string{"-expires-at", "tomorrow"}, 2},
		{[]string{"-expires-at", "2020-01-01T00:00:00Z"}, 2},
		{[]string{"-license", out}, 1},
		{[]string{"-license", pub}, 1},
		{[]string{"-pubkey", out}, 1},
		{[]string{"-pubkey", old}, 1},
		{[]string{"-pubkey", wrongPub}, 1},
		{[]string{"-key", out}, 1},
	} {
		if stdout, stderr, code := runCLI(append(args, tt.flags...)...); code != tt.code || stdout != "" || stderr == "" {
			t.Errorf("flags %v: %d stdout=%q stderr=%q", tt.flags, code, stdout, stderr)
		}
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid renewal wrote output: %v", err)
	}
}
