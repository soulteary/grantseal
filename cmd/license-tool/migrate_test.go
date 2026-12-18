package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/soulteary/grantseal/v2/internal/issuer"
	"github.com/soulteary/grantseal/v2/pkg/license"
)

type migrationCase struct {
	dir, key, pub, source, ledger, list, out string
	order                                    license.Payload
}

func newMigrationCase(t *testing.T) migrationCase {
	t.Helper()
	dir, key, pub := legacyTestKeyPair(t, "k1")
	order := expiredSubscription()
	expiry := timeNow().AddDate(1, 0, 0)
	order.ExpiresAt = &expiry
	m := migrationCase{
		dir: dir, key: key, pub: pub, order: order, source: writeSignedFixture(t, key, order),
		ledger: filepath.Join(dir, "ledger.json"), list: filepath.Join(dir, "current.rev"), out: filepath.Join(dir, "migrated.lic"),
	}
	m.publish(t, key, "k1", license.AlgorithmEd25519, timeNow().Add(-time.Minute), "other-id")
	return m
}

func (m migrationCase) args() []string {
	return []string{
		"migrate", "-json", "-license", m.source, "-source-key-id", m.order.KeyID, "-pubkey", m.pub,
		"-product", m.order.ProductID, "-approval", m.ledger, "-revocation", m.list, "-key-id", "next", "-algorithm", "ml-dsa-65",
	}
}

func (m migrationCase) publish(t *testing.T, key, id string, alg license.Algorithm, when time.Time, revoked string) {
	t.Helper()
	signer, err := issuer.LoadDocumentSigner(alg, id, key)
	if err != nil {
		t.Fatal(err)
	}
	data, err := signer.SignRevocations(issuer.RevocationListOptions{
		ListID: "orders", Sequence: 3, IssuedAt: when, ExpiresAt: when.Add(time.Hour), RevokedIDs: []string{revoked},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.list, data, 0o600); err != nil {
		t.Fatal(err)
	}
	m.approve(t, data)
}

// Calculate the pins from the issuer's original order and distribution,
// independently of the customer-supplied license.
func (m migrationCase) approve(t *testing.T, list []byte) {
	t.Helper()
	raw, err := license.CanonicalBytes(&m.order)
	if err != nil {
		t.Fatal(err)
	}
	approval := fmt.Sprintf(`{"approved":true,"license_id":%q,"payload_sha256":"%x","revocation_sha256":"%x"}`,
		m.order.LicenseID, sha256.Sum256(raw), sha256.Sum256(list))
	if err := os.WriteFile(m.ledger, []byte(approval), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestMigratePreservesApprovedOrder(t *testing.T) {
	m := newMigrationCase(t)
	dry := runJSON(t, exitOK, append(m.args(), "-dry-run")...)
	if dry["status"] != "valid" || dry["code"] != "LICENSE_OK" || dry["dry_run"] != true ||
		dry["license_id"] != m.order.LicenseID || dry["key_id"] != "next" ||
		dry["algorithm"] != "ML-DSA-65" || dry["protocol_version"] != float64(3) {
		t.Fatal(dry)
	}
	plain := m.args()[2:]
	if out, err := callCmd(cmdMigrate, append(plain, "-dry-run", "-key", "missing", "-out", m.out)); err != nil || !strings.Contains(out, "dry run") {
		t.Fatalf("dry run: %q %v", out, err)
	}
	if _, err := os.Stat(m.out); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("dry run wrote a file")
	}

	key, pub, err := issuer.GenerateKeyFiles(license.AlgorithmMLDSA65, "next", m.dir, false)
	if err != nil {
		t.Fatal(err)
	}
	args := append(m.args(), "-key", key, "-out", m.out)
	result := runJSON(t, exitOK, args...)
	dry["dry_run"] = false
	if !reflect.DeepEqual(dry, result) {
		t.Fatal(result)
	}
	data, err := os.ReadFile(m.out)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := migrationRing("next", pub)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := license.NewVerifier(ring).VerifyDocument(data, timeNow(), license.SignaturePolicy{Mode: license.RequirePostQuantum})
	if err != nil {
		t.Fatal(err)
	}
	// v3 output cannot itself enter the historical reissue path.
	runJSON(t, exitRuntime, append(m.args(), "-license", m.out, "-dry-run")...)
	want := m.order
	want.KeyID = "next"
	if !reflect.DeepEqual(*verified.Payload, want) {
		t.Fatalf("unexpected business changes: %+v", *verified.Payload)
	}
	// Reusing an output, input, or secret path cannot overwrite it.
	for _, path := range []string{m.out, m.source, key} {
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if res := runJSON(t, exitRuntime, append(m.args(), "-key", key, "-out", path)...); res["status"] != "invalid" {
			t.Fatal(res)
		}
		after, err := os.ReadFile(path)
		if err != nil || sha256.Sum256(before) != sha256.Sum256(after) {
			t.Fatal("overwrote existing file")
		}
	}
	if out, err := callCmd(cmdMigrate, append(plain, "-key", key, "-out", m.out+".copy")); err != nil || !strings.Contains(out, "migrated license") {
		t.Fatalf("plain migration: %q %v", out, err)
	}
}

func TestMigrateRejection(t *testing.T) {
	m := newMigrationCase(t)
	_, _, badPub := legacyTestKeyPair(t, "other")
	for _, tc := range []struct {
		name  string
		exit  int
		flags []string
	}{
		{"no source key id", exitUsage, []string{"-source-key-id", ""}},
		{"no approval", exitUsage, []string{"-approval", ""}},
		{"no list", exitUsage, []string{"-revocation", ""}},
		{"no target", exitUsage, []string{"-out", ""}},
		{"same key id", exitUsage, []string{"-key-id", "k1"}},
		{"separate key without id", exitUsage, []string{"-revocation-pubkey", m.pub}},
		{"duplicate suite", exitUsage, []string{"-algorithm", "ml-dsa-44"}},
		{"wrong product", exitRuntime, []string{"-product", "other"}},
		{"untrusted key", exitRuntime, []string{"-pubkey", badPub}},
		{"wrong id", exitRuntime, []string{"-source-key-id", "other"}},
		{"missing verification key", exitRuntime, []string{"-pubkey", m.out}},
		{"invalid verification key", exitRuntime, []string{"-pubkey", m.source}},
		{"missing license", exitRuntime, []string{"-license", m.out}},
		{"invalid license", exitRuntime, []string{"-license", m.pub}},
		{"missing record", exitRuntime, []string{"-approval", m.out}},
		{"missing list", exitRuntime, []string{"-revocation", m.out}},
		{"missing list key", exitRuntime, []string{"-revocation-pubkey", m.out, "-revocation-key-id", "r"}},
		{"wrong signing key type", exitRuntime, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append(m.args(), "-key", m.key, "-out", m.out)
			if res := runJSON(t, tc.exit, append(args, tc.flags...)...); res["status"] != "invalid" {
				t.Fatal(res)
			}
		})
	}
	args := m.args()
	runJSON(t, exitUsage, append([]string{"migrate", "-json", "-dry-run"}, args[2:len(args)-2]...)...)
	for _, target := range []string{"ed25519", "unknown", ""} {
		args[len(args)-1] = target
		runJSON(t, exitUsage, append(args, "-dry-run")...)
	}
	if _, err := os.Stat(m.out); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected output")
	}
}

func TestMigrateRequiresActiveApprovedOrder(t *testing.T) {
	m := newMigrationCase(t)
	invalid := m.order
	invalid.SchemaVersion = 1
	if err := (migrationInputs{}).authorize(&license.VerifyResult{Payload: &invalid}, license.NewKeyRing()); !errors.Is(err, license.ErrUnsupportedSchema) {
		t.Fatalf("accepted non-v2 claims: %v", err)
	}
	// An attacker or an accidental second order can present a *validly*
	// signed license with the same ID but a different set of terms.
	changed := m.order
	changed.Limits = map[string]int64{"seats": 51}
	m.source = writeSignedFixture(t, m.key, changed)
	if v := runJSON(t, exitRuntime, append(m.args(), "-dry-run")...); v["code"] != "LICENSE_MIGRATION_DENIED" {
		t.Fatal(v)
	}
	m.source = writeSignedFixture(t, m.key, m.order)

	data, err := os.ReadFile(m.ledger)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.ledger, []byte{0xff}, 0o600); err != nil {
		t.Fatal(err)
	}
	runJSON(t, exitUsage, append(m.args(), "-dry-run")...)
	for _, replacement := range []string{`"approved":false`, `"Approved":true`, `"approved":[]`, `"approved":true,"extra":0`, `"approved":false,"approved":true`} {
		altered := strings.Replace(string(data), `"approved":true`, replacement, 1)
		if err := os.WriteFile(m.ledger, []byte(altered), 0o600); err != nil {
			t.Fatal(err)
		}
		exit := exitRuntime
		if strings.Count(altered, `"approved"`) > 1 {
			exit = exitUsage
		}
		runJSON(t, exit, append(m.args(), "-dry-run")...)
	}
	for _, tc := range []struct {
		code   string
		change func(*license.Payload)
	}{
		{"LICENSE_EXPIRED", func(p *license.Payload) { t := timeNow().Add(-time.Minute); p.ExpiresAt = &t }},
		{"LICENSE_NOT_YET_VALID", func(p *license.Payload) { t := timeNow().Add(time.Hour); p.NotBefore = &t }},
		{"LICENSE_NOT_YET_VALID", func(p *license.Payload) { p.IssuedAt = timeNow().Add(time.Hour); p.NotBefore = nil }},
		{"LICENSE_FILE_TOO_LARGE", func(p *license.Payload) { p.CustomerName = strings.Repeat("x", 46_000) }},
	} {
		n := m
		tc.change(&n.order)
		n.source = writeSignedFixture(t, n.key, n.order)
		n.publish(t, n.key, "k1", license.AlgorithmEd25519, timeNow(), "other")
		if v := runJSON(t, exitRuntime, append(n.args(), "-dry-run")...); v["code"] != tc.code {
			t.Fatalf("want %s got %v", tc.code, v)
		}
	}
}

func TestMigrateAuthenticatedRevocations(t *testing.T) {
	m := newMigrationCase(t)
	old, err := os.ReadFile(m.list)
	if err != nil {
		t.Fatal(err)
	}
	assertCode := func(code string, extra ...string) {
		t.Helper()
		args := append(m.args(), "-dry-run")
		if v := runJSON(t, exitRuntime, append(args, extra...)...); v["code"] != code {
			t.Fatalf("want %s got %v", code, v)
		}
	}
	m.publish(t, m.key, "k1", license.AlgorithmEd25519, timeNow(), m.order.LicenseID)
	assertCode("LICENSE_REVOKED")
	if err := os.WriteFile(m.list, old, 0o600); err != nil {
		t.Fatal(err)
	}
	assertCode("LICENSE_REVOCATION_STALE")
	m.publish(t, m.key, "k1", license.AlgorithmEd25519, timeNow().Add(-2*time.Hour), "other")
	assertCode("LICENSE_REVOCATION_EXPIRED")
	m.publish(t, m.key, "k1", license.AlgorithmEd25519, timeNow().Add(time.Minute), "other")
	assertCode("LICENSE_REVOCATION_FROM_FUTURE")
	revKey, revPub, err := issuer.GenerateKeyFiles(license.AlgorithmMLDSA44, "rev", m.dir, false)
	if err != nil {
		t.Fatal(err)
	}
	m.publish(t, revKey, "rev", license.AlgorithmMLDSA44, timeNow(), "other")
	if v := runJSON(t, exitOK, append(m.args(), "-revocation-key-id", "rev", "-revocation-pubkey", revPub, "-dry-run")...); v["status"] != "valid" {
		t.Fatal(v)
	}
	assertCode("LICENSE_KEY_UNKNOWN")
}
