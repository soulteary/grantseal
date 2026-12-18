package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

func TestAlgorithmCatalog(t *testing.T) {
	catalog := runJSON(t, exitOK, "algorithms", "-json")
	list := catalog["algorithms"].([]any)
	out, diag, code := runCLI("algorithms")
	if catalog["default_algorithm"] != "ML-DSA-65" || catalog["default_policy"] != "require-post-quantum" ||
		!strings.Contains(out, "ML-DSA-65 signing, require-post-quantum verification") {
		t.Fatal("missing or incorrect CLI defaults")
	}
	if len(list) != 5 || code != 0 || diag != "" {
		t.Fatalf("catalog size=%d exit=%d %q", len(list), code, diag)
	}
	for _, a := range license.Algorithms() {
		if !strings.Contains(out, a.Name) || !strings.Contains(out, string(a.Algorithm)) {
			t.Fatalf("missing %s", a.Name)
		}
	}
	if err := cmdAlgorithms(nil, failWriter{}, io.Discard); err == nil {
		t.Fatal("ignored output failure")
	}
	for _, cmd := range []string{"algorithms", "migrate"} {
		if out, diag, exit := runCLI(cmd, "-h"); exit != 0 || out != "" || diag == "" {
			t.Fatalf("help %s: exit=%d", cmd, exit)
		}
	}
}

func TestSignatureSuiteHelp(t *testing.T) {
	for _, tc := range []struct {
		command string
		want    []string
		reject  string
	}{
		{"keygen", []string{"ml-dsa-65 (default)"}, "ed25519 (default)"},
		{"verify", []string{"legacy-compatible", "default require-post-quantum"}, "default legacy-only"},
		{"migrate", []string{"required target suite"}, "ml-dsa-65 (default)"},
		{"migrate-check", []string{
			"default require-post-quantum", "require-hybrid",
			"paired with -min-revocation-sequence (required)",
			"paired with -revocation-list-id (required)",
		}, "legacy-"},
		{"inspect", []string{"entitlements", "default require-post-quantum"}, ""},
		{"renew", []string{"Must match the original suite"}, ""},
		{"revoke-list", []string{"-algorithm ed25519", "rejected by CLI verify"}, ""},
	} {
		t.Run(tc.command, func(t *testing.T) {
			_, help, code := runCLI(tc.command, "-h")
			if code != exitOK {
				t.Fatalf("-h exited with %d: %s", code, help)
			}
			if tc.reject != "" && strings.Contains(help, tc.reject) {
				t.Errorf("unexpected %q in help: %s", tc.reject, help)
			}
			for _, want := range tc.want {
				if !strings.Contains(help, want) {
					t.Errorf("missing %q in help: %s", want, help)
				}
			}
		})
	}
}

func makeCLIKeys(t *testing.T, dir, id, name string) (string, string) {
	t.Helper()
	priv, pub := filepath.Join(dir, id+"-private.key"), filepath.Join(dir, id+"-public.key")
	result := runJSON(t, exitOK, "keygen", "-json", "-algorithm", name, "-key-id", id, "-out-dir", dir)
	if result["key_id"] != id || result["private_key_path"] != priv || result["public_key_path"] != pub {
		t.Fatal("unexpected key metadata")
	}
	got := runJSON(t, exitOK, "public-key", "-json", "-algorithm", name, "-key", priv)
	if got["public_key"] != pubB64(t, pub) || result["public_key"] != got["public_key"] || got["algorithm"] != result["algorithm"] {
		t.Fatal("public key derivation mismatch")
	}
	// Private bytes must never be reflected, even for a mismatched key type.
	secret, err := os.ReadFile(priv)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(strings.TrimSpace(string(secret)), ":")
	wrong := "ed25519"
	if name == wrong {
		wrong = "ml-dsa-65"
	}
	out, diag, code := runCLI("public-key", "-json", "-algorithm", wrong, "-key", priv)
	if code != exitRuntime || !json.Valid([]byte(out)) || strings.Contains(out+diag, parts[len(parts)-1]) {
		t.Fatal("mismatched private key was accepted or disclosed")
	}
	return priv, pub
}

func TestCLISignatureSuiteLifecycle(t *testing.T) {
	for _, a := range license.Algorithms() {
		t.Run(a.Name, func(t *testing.T) {
			dir := t.TempDir()
			key, pub := makeCLIKeys(t, dir, "issuer", a.Name)
			cfg := writeIssueConfig(t, dir, "issuer")
			lic := filepath.Join(dir, "license.lic")
			policy := "require-post-quantum"
			if a.Algorithm == license.AlgorithmEd25519 {
				policy = "legacy-only"
			} else if a.Algorithm == license.AlgorithmHybrid {
				policy = "require-hybrid"
			}
			runJSON(t, exitOK, "lint", "-json", "-algorithm", a.Name, "-config", cfg)
			runJSON(t, exitOK, "issue", "-json", "-algorithm", a.Name, "-key", key, "-config", cfg, "-out", lic)
			inspection := runJSON(t, exitOK, "inspect", "-json", "-policy", policy, "-pubkey", pub, "-license", lic)
			if inspection["status"] != "verified" || inspection["entitlements_checked"] != false || inspection["purpose"] != "license" || inspection["payload"] == nil {
				t.Fatal("missing authenticated metadata")
			}
			args := []string{"verify", "-json", "-pubkey", pub, "-license", lic, "-product", "prod-1"}
			check := runJSON(t, exitOK, append(args, "-policy", policy)...)
			for _, result := range []map[string]any{inspection, check} {
				if result["code"] != "LICENSE_OK" || result["protocol_version"] != float64(a.ProtocolVersion) ||
					result["algorithm"] != string(a.Algorithm) || result["key_id"] != "issuer" {
					t.Fatalf("incorrect metadata for %s", a.Name)
				}
			}
			if a.ProtocolVersion == 3 {
				runJSON(t, exitOK, args...)
				runJSON(t, exitRuntime, append(args, "-policy", "legacy-only")...)
			} else {
				runJSON(t, exitRuntime, args...)
				runJSON(t, exitRuntime, append(args, "-policy", "require-post-quantum")...)
			}
			if a.Algorithm != license.AlgorithmHybrid {
				result := runJSON(t, exitRuntime, append(args, "-policy", "require-hybrid")...)
				if len(result) != 2 || result["code"] != string(license.CodeSignaturePolicy) {
					t.Fatal("policy failure must return only failure status and code")
				}
			}

			next := filepath.Join(dir, "renewed.lic")
			newKey, newPub := makeCLIKeys(t, dir, "rotated", a.Name)
			renew := []string{"renew", "-json", "-license", lic, "-pubkey", pub, "-key", newKey, "-key-id", "rotated", "-expires-at", "3000-01-01T00:00:00Z", "-out", next}
			if a.Algorithm != license.DefaultAlgorithm {
				runJSON(t, exitUsage, append(renew, "-policy", policy)...) // never switch suites during renewal
			}
			runJSON(t, exitOK, append(renew, "-algorithm", a.Name, "-policy", policy)...)
			delta := runJSON(t, exitOK, "diff", "-json", "-old", lic, "-new", next, "-pubkey", pub, "-new-pubkey", newPub, "-policy", policy)
			if len(delta["changes"].([]any)) < 2 {
				t.Fatal("expected changes to expiry and key ID")
			}
			ring := writeKeyring(t, dir, map[string]any{"key_id": "issuer", "public_key": pubB64(t, pub)}, map[string]any{"key_id": "rotated", "public_key": pubB64(t, newPub)})
			verifyNew := []string{"verify", "-json", "-license", next, "-keyring", ring, "-policy", policy, "-product", "prod-1"}
			if runJSON(t, exitOK, verifyNew...)["license_id"] != check["license_id"] {
				t.Fatal("renewal changed the license ID")
			}
			list := filepath.Join(dir, "revocation.json")
			runJSON(t, exitOK, "revoke-list", "-json", "-algorithm", a.Name, "-key", key, "-key-id", "issuer", "-list-id", "prod-1", "-sequence", "1", "-ttl", "2h", "-ids", check["license_id"].(string), "-out", list)
			if runJSON(t, exitRuntime, append(verifyNew, "-revocation", list)...)["code"] != "LICENSE_REVOKED" {
				t.Fatal("revocation did not survive key rotation and renewal")
			}
		})
	}
}

func TestBatchPostQuantumAndRevocationPolicy(t *testing.T) {
	dir, oldKey, oldPub := legacyTestKeyPair(t, "legacy")
	key, pub := makeCLIKeys(t, dir, "next", "ml-dsa-65")
	writeIssueConfig(t, dir, "next")
	fp := "fp:v2:sha256:" + strings.Repeat("a", 64)
	writeBatchFixture(t, dir, "device.request", map[string]any{"schema_version": 1, "product_id": "prod-1", "product_namespace": "prod-1", "fingerprint": fp})
	manifest := writeBatchFixture(t, dir, "manifest.json", map[string]any{"items": []batchItem{
		{Config: "issue-config.json", Request: "device.request", Out: "bound.lic"},
		{Config: "issue-config.json", Out: "plain.lic"},
	}})
	dst := filepath.Join(dir, "issued")
	runJSON(t, exitOK, "batch", "-json", "-manifest", manifest, "-key", key, "-algorithm", "ml-dsa-65", "-out-dir", dst)
	rev := filepath.Join(dir, "old.json")
	runJSON(t, exitOK, "revoke-list", "-json", "-algorithm", "ed25519", "-key", oldKey, "-key-id", "legacy", "-ids", "other", "-list-id", "prod-1", "-sequence", "1", "-ttl", "1h", "-out", rev)
	old := map[string]any{"key_id": "legacy", "public_key": pubB64(t, oldPub)}
	current := map[string]any{"key_id": "next", "public_key": pubB64(t, pub)}
	ring := writeKeyring(t, dir, old, current)
	bound := filepath.Join(dst, "bound.lic")
	args := []string{"verify", "-json", "-license", bound, "-product", "prod-1", "-keyring", ring}
	if runJSON(t, exitRuntime, args...)["code"] != "LICENSE_DEVICE_MISMATCH" {
		t.Fatal("missing device was accepted")
	}
	args = append(args, "-device", fp)
	runJSON(t, exitOK, args...)
	if runJSON(t, exitRuntime, append(args, "-revocation", rev)...)["code"] != string(license.CodeSignaturePolicy) {
		t.Fatal("a legacy revocation list was accepted under a strict policy")
	}
	for _, field := range []string{"revoked", "enabled", "not_after"} {
		switch field {
		case "revoked":
			current[field] = true
		case "enabled":
			current[field] = false
		default:
			current[field] = "2000-01-01T00:00:00Z"
		}
		writeKeyring(t, dir, old, current)
		runJSON(t, exitRuntime, args...)
		delete(current, field)
	}
	legacy := filepath.Join(dir, "legacy.lic")
	runJSON(t, exitOK, "issue", "-json", "-algorithm", "ed25519", "-key", oldKey, "-config", writeIssueConfig(t, dir, "legacy"), "-out", legacy)
	delta := runJSON(t, exitOK, "diff", "-json", "-policy", "legacy-compatible", "-old", legacy, "-new", bound, "-pubkey", oldPub, "-new-pubkey", pub)
	fields := map[string]bool{}
	for _, change := range delta["changes"].([]any) {
		fields[change.(map[string]any)["field"].(string)] = true
	}
	if !fields["protocol_version"] || !fields["algorithm"] {
		t.Fatal("diff must report signature suite and protocol changes")
	}
}

func TestPostQuantumCLIInputErrors(t *testing.T) {
	for _, args := range [][]string{
		{"algorithms", "-json", "bad"},
		{"algorithms", "-json", "-bad"},
		{"keygen", "-json", "-algorithm", "unknown"},
		{"keygen", "-json", "-algorithm", "hybrid", "-algorithm", "ed25519"},
		{"public-key", "-json", "-algorithm", ""},
		{"verify", "-json", "unexpected", "-policy", "require-hybrid"},
		{"verify", "-json", "-license", "a", "-pubkey", "p", "-product", "app", "-revocation-keyring", "ring"},
		{"verify", "-json", "-license", "a", "-pubkey", "p", "-product", "app", "-clock-skew", "-5s"},
		{"verify", "-json", "-policy", "require-hybrid", "-policy", "legacy-compatible"},
		{"verify", "-json", "-license", "a", "-pubkey", "p", "-product", "app", "-policy", "unknown"},
		{"renew", "-json", "-license", "a", "-pubkey", "p", "-out", "n", "-key", "k", "-key-id", "k", "-expires-at", "3000-01-01T00:00:00Z", "-policy", "unknown"},
		{"inspect", "-json", "-pubkey", "p", "-license", "a", "-policy", ""},
		{"diff", "-json", "-old", "a", "-new", "b", "-pubkey", "p", "-policy", "unknown"},
		{"revoke-list", "-json", "-algorithm", "ml-dsa-44", "-v1", "-key", "p", "-key-id", "k", "-ids", "id"},
	} {
		runJSON(t, exitUsage, args...)
	}
	big := writeLintFixture(t, issueConfig{KeyID: "k", ProductID: "app", Edition: "basic", LicenseType: "lifetime", CustomerName: strings.Repeat("a", 46*1024)})
	runJSON(t, exitOK, "lint", "-json", "-algorithm", "ed25519", "-config", big)
	// A configuration fitting the legacy cap must still reserve a full
	// ML-DSA-65 signature when the algorithm is omitted.
	if result := runJSON(t, exitUsage, "lint", "-json", "-config", big); result["code"] != "LICENSE_FILE_TOO_LARGE" {
		t.Fatal("default lint did not reserve an ML-DSA-65 signature")
	}
	for _, cmd := range []string{"lint", "issue"} {
		args := []string{cmd, "-json", "-algorithm", "ml-dsa-87", "-config", big}
		if cmd == "issue" {
			args = append(args, "-key", big+".missing")
		}
		if runJSON(t, exitUsage, args...)["code"] != "LICENSE_FILE_TOO_LARGE" {
			t.Fatal("size preflight did not reserve the larger signature")
		}
	}
}

func TestInspectRejectsIncompleteHybrid(t *testing.T) {
	dir := t.TempDir()
	key, pub := makeCLIKeys(t, dir, "h", "hybrid")
	cfg := writeIssueConfig(t, dir, "h")
	out, diag, exit := runCLI("issue", "-algorithm", "hybrid", "-key", key, "-config", cfg)
	var env license.EnvelopeV3
	if exit != 0 || diag != "" || json.Unmarshal([]byte(out), &env) != nil || len(env.Signatures) != 1 {
		t.Fatal("invalid stdout document")
	}
	// Delete the final component. A malformed file must not reveal any claims.
	sig, err := base64.URLEncoding.Strict().DecodeString(env.Signatures[0])
	if err != nil || len(sig) <= ed25519.SignatureSize {
		t.Fatal("malformed composite test fixture")
	}
	env.Signatures[0] = base64.URLEncoding.EncodeToString(sig[:len(sig)-ed25519.SignatureSize])
	path := writeBatchFixture(t, dir, "truncated.lic", env)
	result := runJSON(t, exitRuntime, "inspect", "-json", "-policy", "require-hybrid", "-license", path, "-pubkey", pub)
	if len(result) != 2 || result["status"] != "invalid" {
		t.Fatal("unauthenticated metadata or claims were printed")
	}
}

func TestCLIKeyringRejectsAmbiguousTrustSettings(t *testing.T) {
	dir := t.TempDir()
	out, diag, exit := runCLI("keygen", "-algorithm", "ml-dsa-65", "-key-id", "trusted", "-out-dir", dir)
	if exit != exitOK || diag != "" || !strings.Contains(out, "grantseal-public-v3:ML-DSA-65:") {
		t.Fatal("expected tagged keygen output")
	}
	pub := filepath.Join(dir, "trusted-public.key")
	key := filepath.Join(dir, "trusted-private.key")
	file := filepath.Join(dir, "test.lic")
	runJSON(t, exitOK, "issue", "-json", "-config", writeIssueConfig(t, dir, "trusted"), "-algorithm", "ml-dsa-65", "-key", key, "-out", file)
	valid := pubB64(t, pub)
	args := []string{"verify", "-json", "-license", file, "-product", "prod-1", "-policy", "require-post-quantum", "-keyring"}
	for _, fields := range []map[string]any{
		{"key_id": "trusted", "public_key": valid, "enabled": nil},
		{"key_id": "trusted", "public_key": valid, "revoked": true, "REVOKED": false},
		{"key_id": "trusted", "public_key": valid, "not_after": nil},
		{"key_id": "trusted", "public_key": valid, "algorithm": "another"},
	} {
		path := writeKeyring(t, dir, fields)
		runJSON(t, exitUsage, append(args, path)...)
	}
	for _, encoded := range []string{
		strings.Replace(valid, ":ML-DSA-65:", ":unknown:", 1),
		strings.Replace(valid, ":ML-DSA-65:", ":ML-DSA-44:", 1),
		" " + valid, valid + "\n\n",
	} {
		path := writeKeyring(t, dir, map[string]any{"key_id": "trusted", "public_key": encoded})
		runJSON(t, exitRuntime, append(args, path)...)
	}
	path := writeKeyring(t, dir, map[string]any{"key_id": "trusted", "public_key": valid})
	runJSON(t, exitUsage, append(args, path, "-pubkey", "trusted="+pub)...)
}

// Exercise the same no-flag flow a new deployment sees, with independently
// pinned expectations so changing a constant alone cannot make this pass.
func TestCLIDefaultSuite(t *testing.T) {
	dir := t.TempDir()
	keys := runJSON(t, exitOK, "keygen", "-json", "-key-id", "current", "-out-dir", dir)
	priv, pub := filepath.Join(dir, "current-private.key"), filepath.Join(dir, "current-public.key")
	derived := runJSON(t, exitOK, "public-key", "-json", "-key", priv)
	if keys["algorithm"] != "ML-DSA-65" || derived["algorithm"] != "ML-DSA-65" ||
		keys["public_key"] != derived["public_key"] || derived["public_key"] != pubB64(t, pub) {
		t.Fatal("unexpected default key pair")
	}
	cfg := writeIssueConfig(t, dir, "current")
	path := filepath.Join(dir, "customer.lic")
	runJSON(t, exitOK, "issue", "-json", "-config", cfg, "-key", priv, "-out", path)
	verify := []string{"verify", "-json", "-license", path, "-pubkey", pub, "-product", "prod-1"}
	result := runJSON(t, exitOK, verify...)
	inspection := runJSON(t, exitOK, "inspect", "-json", "-license", path, "-pubkey", pub)
	for _, report := range []map[string]any{result, inspection} {
		if report["code"] != "LICENSE_OK" || report["key_id"] != "current" ||
			report["protocol_version"] != float64(3) || report["algorithm"] != "ML-DSA-65" {
			t.Fatal("expected an authenticated default v3 document")
		}
	}
	list := filepath.Join(dir, "orders.rev")
	runJSON(t, exitOK, "revoke-list", "-json", "-key", priv, "-key-id", "current",
		"-ids", result["license_id"].(string), "-list-id", "orders", "-sequence", "1", "-ttl", "1h", "-out", list)
	if r := runJSON(t, exitRuntime, append(verify, "-revocation", list)...); r["code"] != "LICENSE_REVOKED" {
		t.Fatal("default list must revoke the license", r)
	}
}

// A classic key in the trusted ring or on disk cannot opt the CLI into v2.
func TestCLILegacyRequiresExplicitSelection(t *testing.T) {
	dir, key, pub := legacyTestKeyPair(t, "old")
	cfg := writeIssueConfig(t, dir, "old")
	for _, args := range [][]string{
		{"public-key", "-json", "-key", key},
		{"issue", "-json", "-config", cfg, "-key", key},
		{"revoke-list", "-json", "-key", key, "-key-id", "old", "-ids", "old", "-list-id", "orders", "-sequence", "1", "-ttl", "1h"},
	} {
		if result := runJSON(t, exitRuntime, args...); result["code"] != "LICENSE_UNSUPPORTED_ALGORITHM" {
			t.Fatal(args[0], result)
		}
	}
	path := filepath.Join(dir, "historical.lic")
	runJSON(t, exitOK, "issue", "-json", "-algorithm", "ed25519", "-config", cfg, "-key", key, "-out", path)
	for _, args := range [][]string{
		{"verify", "-license", path, "-product", "prod-1"},
		{"inspect", "-license", path},
		{"diff", "-old", path, "-new", path},
		{"renew", "-license", path, "-key", key, "-key-id", "old", "-algorithm", "ed25519", "-expires-at", "3000-01-01T00:00:00Z", "-out", path + ".renewed"},
	} {
		args = append(args, "-json", "-pubkey", pub)
		if result := runJSON(t, exitRuntime, args...); result["code"] != "LICENSE_SIGNATURE_POLICY" || len(result) != 2 {
			t.Fatal(args[0], result)
		}
		runJSON(t, exitOK, append(args, "-policy", "legacy-compatible")...)
	}
}
