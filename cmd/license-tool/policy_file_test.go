package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

func TestPolicyFileLifecycle(t *testing.T) {
	dir := t.TempDir()
	key, pub := makeCLIKeys(t, dir, "k1", "ml-dsa-65")
	original := filepath.Join(dir, "original.lic")
	renewed := filepath.Join(dir, "renewed.lic")
	runJSON(t, exitOK, "issue", "-json", "-algorithm", "ml-dsa-65", "-key", key,
		"-config", writeIssueConfig(t, dir, "k1"), "-out", original)
	allow := writeBatchFixture(t, dir, "allow.json", map[string]any{
		"mode": "require-post-quantum", "min_protocol_version": 3,
		"allowed_algorithms": []string{"ml-dsa-65"},
	})
	retired := writeBatchFixture(t, dir, "retired.json", map[string]any{
		"mode": "require-post-quantum", "retire_at": map[string]string{"ml-dsa-65": "2001-01-01T00:00:00Z"},
	})

	// The same file must constrain all commands, even those whose default
	// would normally accept this signature.
	for _, args := range [][]string{
		{"inspect", "-license", original},
		{"verify", "-license", original, "-product", "prod-1"},
		{
			"renew", "-license", original, "-key", key, "-key-id", "k1",
			"-algorithm", "ml-dsa-65", "-expires-at", "3000-01-01T00:00:00Z", "-out", renewed,
		},
		{"diff", "-old", original, "-new", renewed},
	} {
		args = append(args, "-json", "-pubkey", pub, "-policy-file")
		rejected := runJSON(t, exitRuntime, append(args, retired)...)
		if len(rejected) != 2 || rejected["code"] != string(license.CodeSignaturePolicy) {
			t.Fatalf("%s failed to enforce retirement: %v", args[0], rejected)
		}
		runJSON(t, exitOK, append(args, allow)...)
	}

	// A valid signature from a second trusted PQ key can still be outside the
	// configured allowlist. Check both diff's second input and a separate list.
	secondKey, secondPub := makeCLIKeys(t, dir, "other", "ml-dsa-44")
	other := filepath.Join(dir, "other.lic")
	runJSON(t, exitOK, "issue", "-json", "-algorithm", "ml-dsa-44", "-key", secondKey,
		"-config", writeIssueConfig(t, dir, "other"), "-out", other)
	rev := filepath.Join(dir, "list.rev")
	runJSON(t, exitOK, "revoke-list", "-json", "-algorithm", "ml-dsa-44", "-key", secondKey,
		"-key-id", "other", "-ids", "unrelated", "-list-id", "prod-1", "-sequence", "1", "-ttl", "1h", "-out", rev)
	ring := writeKeyring(t, dir, map[string]any{"key_id": "other", "public_key": pubB64(t, secondPub)})
	for _, args := range [][]string{
		{"diff", "-old", original, "-new", other, "-new-pubkey", secondPub},
		{"verify", "-license", original, "-product", "prod-1", "-revocation-keyring", ring, "-revocation", rev},
	} {
		args = append(args, "-json", "-pubkey", pub)
		runJSON(t, exitOK, append(args, "-policy", "require-post-quantum")...)
		if result := runJSON(t, exitRuntime, append(args, "-policy-file", allow)...); result["code"] != string(license.CodeSignaturePolicy) {
			t.Fatalf("%s failed to constrain the second document: %v", args[0], result)
		}
	}
}

func TestPolicyFileInputErrors(t *testing.T) {
	dir, key, pub := newTestKeyPair(t, "k1")
	file := issueTestLicense(t, dir, "k1", key)
	base := []string{"verify", "-json", "-license", file, "-pubkey", pub, "-product", "prod-1"}
	path := filepath.Join(dir, "trusted.json")
	for _, args := range [][]string{
		{"-policy-file="},
		{"-policy-file", " "},
		{"-policy-file", path, "-policy-file", path},
		{"-policy", "legacy-only", "-policy-file", path},
		{"-policy-file", path, "-policy", "legacy-only"},
	} {
		if result := runJSON(t, exitUsage, append(base, args...)...); result["code"] != "CLI_USAGE" {
			t.Fatalf("unexpected policy option diagnostic: %v", result)
		}
	}

	args := append(base, "-policy-file", path)
	if result := runJSON(t, exitRuntime, args...); result["code"] != string(license.CodeFileNotFound) {
		t.Fatalf("missing policy file: %v", result)
	}
	const marker = "untrusted-policy-input"
	for _, text := range []string{
		"",
		"{\"mode\":\"legacy-only\",\"mode\":\"legacy-only\"}",
		"{\"mode\":\"legacy-only\",\"unknown\":\"" + marker + "\"}",
		"{\"mode\":\"legacy-only\"}" + strings.Repeat(" ", license.MaxSignaturePolicySize),
	} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		out, diag, exit := runCLI(args...)
		var result map[string]string
		if exit != exitUsage || json.Unmarshal([]byte(out), &result) != nil || len(result) != 2 ||
			result["code"] != string(license.CodeSignaturePolicy) || strings.Contains(out+diag, marker) {
			t.Fatal("invalid policy file was accepted, echoed or misclassified")
		}
	}
}
