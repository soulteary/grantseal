package main

import (
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

func TestLicenseDiff(t *testing.T) {
	_, key, pub := legacyTestKeyPair(t, "k1")
	_, newKey, newPub := legacyTestKeyPair(t, "k2")
	p := expiredSubscription()
	p.Features = nil
	old := writeSignedFixture(t, key, p)
	p.Features = []string{"export", "api"}
	p.CustomerName = ""
	p.KeyID = "k2"
	p.Limits["seats"] = 100
	newPath := writeSignedFixture(t, newKey, p)
	args := []string{"diff", "-policy", "legacy-only", "-old", old, "-new", newPath, "-pubkey", pub, "-new-pubkey", newPub}
	text, stderr, code := runCLI(args...)
	const want = "customer_name: \"Example Inc.\" -> null\n" +
		"features: null -> [\"export\",\"api\"]\n" +
		"key_id: \"k1\" -> \"k2\"\n" +
		"limits: {\"seats\":50} -> {\"seats\":100}\n"
	if code != 0 || text != want {
		t.Fatalf("text diff: %d %q %q", code, text, stderr)
	}
	out, stderr, code := runCLI(append(args, "-json")...)
	var report struct {
		Changes []licenseChange `json:"changes"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &report) != nil || len(report.Changes) != 4 {
		t.Fatalf("JSON diff: %d %s %s", code, out, stderr)
	}
	if report.Changes[0].Field != "customer_name" || string(report.Changes[0].New) != "null" ||
		string(report.Changes[1].Old) != "null" || report.Changes[3].Field != "limits" {
		t.Fatalf("unexpected changes: %s", out)
	}
	if err := cmdDiff(args[1:], failWriter{}, io.Discard); err == nil {
		t.Fatal("expected diff stdout write failure")
	}
}

func TestLicenseDiffUnchanged(t *testing.T) {
	dir, key, pub := newTestKeyPair(t, "k1")
	source := issueTestLicense(t, dir, "k1", key)
	args := []string{"diff", "-old", source, "-new", source, "-pubkey", pub}
	if out, _, code := runCLI(args...); code != 0 || out != "No changes\n" {
		t.Fatalf("same input: %d %q", code, out)
	}
	out, _, code := runCLI(append(args, "-json")...)
	var result struct {
		Changes []licenseChange `json:"changes"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &result) != nil || result.Changes == nil || len(result.Changes) != 0 {
		t.Fatalf("expected empty JSON array: %d %q", code, out)
	}
}

func TestLicenseDiffErrors(t *testing.T) {
	dir, key, pub := newTestKeyPair(t, "k1")
	_, _, wrongPub := newTestKeyPair(t, "k2")
	source := issueTestLicense(t, dir, "k1", key)
	args := []string{"diff", "-old", source, "-new", source, "-pubkey", pub}
	if out, _, code := runCLI("diff", "-json", "-unknown"); code != 2 || !json.Valid([]byte(out)) {
		t.Fatalf("invalid flag: %d %q", code, out)
	}
	for _, flags := range [][]string{{"-bad-flag"}, {"extra"}, {"-pubkey", ""}} {
		if out, _, code := runCLI(append(args, flags...)...); code != 2 || out != "" {
			t.Fatalf("usage %v: %d %q", flags, code, out)
		}
	}
	if out, stderr, code := runCLI(append(args, "-pubkey", wrongPub)...); code != 1 || out != "" || !strings.Contains(stderr, "old license") {
		t.Fatalf("old signature failure: %d %q %q", code, out, stderr)
	}
	out, stderr, code := runCLI(append(args, "-new-pubkey", wrongPub, "-json")...)
	if code != 1 || !json.Valid([]byte(out)) || !strings.Contains(out, string(license.CodeSignatureInvalid)) || strings.Contains(out, "changes") {
		t.Fatalf("new signature failure: %d %q %q", code, out, stderr)
	}
}
