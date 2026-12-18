package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runJSON(t *testing.T, exit int, args ...string) map[string]any {
	t.Helper()
	out, diag, got := runCLI(args...)
	var value map[string]any
	if err := json.Unmarshal([]byte(out), &value); err != nil || got != exit || value == nil {
		t.Fatalf("%s: expected one object and exit %d, got %q, %q, exit %d (%v)", args[0], exit, out, diag, got, err)
	}
	return value
}

func TestJSONCLI(t *testing.T) {
	v := runJSON(t, exitOK, "version", "-json")
	if v["version"] != version || v["name"] != "license-tool" {
		t.Fatalf("unexpected version: %v", v)
	}
	dir, priv, pub := newTestKeyPair(t, "k1")
	file := issueTestLicense(t, dir, "k1", priv)
	broken := filepath.Join(dir, "bad.lic")
	if err := os.WriteFile(broken, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		exit int
		code string
		args []string
	}{
		{"bad diff flag", exitUsage, "CLI_USAGE", []string{"diff", "-json", "-unknown"}},
		{"bad batch flag", exitUsage, "CLI_USAGE", []string{"batch", "-json", "-unknown"}},
		{"bad batch argument", exitUsage, "CLI_USAGE", []string{"batch", "-json", "extra"}},
		{"flags", exitUsage, "CLI_USAGE", []string{"version", "-json", "-unknown"}},
		{"product required", exitUsage, "CLI_USAGE", []string{"verify", "-json", "-license", file, "-pubkey", pub}},
		{"missing file", exitRuntime, "LICENSE_FILE_NOT_FOUND", []string{"verify", "-json", "-license", filepath.Join(dir, "missing"), "-pubkey", pub, "-product", "prod-1"}},
		{"bad file", exitRuntime, "LICENSE_MALFORMED", []string{"verify", "-json", "-license", broken, "-pubkey", pub, "-product", "prod-1"}},
		{"wrong product", exitRuntime, "LICENSE_PRODUCT_MISMATCH", []string{"verify", "-json", "-license", file, "-pubkey", pub, "-product", "other"}},
		{"missing flags", exitUsage, "CLI_USAGE", []string{"verify", "-json"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := runJSON(t, tc.exit, tc.args...)
			if len(report) != 2 || report["status"] != "invalid" || report["code"] != tc.code {
				t.Fatalf("unexpected response: %v", report)
			}
		})
	}
	var out strings.Builder
	if err := writeCLIError(&out, flag.ErrHelp); !errors.Is(err, flag.ErrHelp) || out.Len() != 0 {
		t.Fatal("help must not emit JSON errors")
	}
	if err := writeJSON(io.Discard, make(chan int)); err == nil {
		t.Fatal("expected encoding error")
	}
	underlying := errors.New("internal error")
	if err := writeCLIError(failWriter{}, underlying); err == nil || errors.Is(err, underlying) {
		t.Fatal("missing write failure")
	}
	if err := writeCLIError(&out, underlying); !errors.Is(err, underlying) || !strings.Contains(out.String(), "CLI_ERROR") || strings.Contains(out.String(), underlying.Error()) {
		t.Fatalf("unexpected failure: %q", out.String())
	}
}

// Exercise the public command dispatcher across the issuer/client hand-off.
// Use synthetic fingerprints so this also runs on machines without an ID.
func TestOfflineDeliveryLifecycle(t *testing.T) {
	dir, priv, pub := newTestKeyPair(t, "k1")
	write := func(name, body string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cfg := write("config.json", `{"key_id":"k1","product_id":"acme-app","customer_id":"customer","edition":"basic","features":["export_pdf"],"limits":{"max_seats":4},"license_type":"subscription","expires_at":"2098-01-01T00:00:00Z"}`)
	fp := "fp:v2:sha256:" + strings.Repeat("ab", 32)
	request := write("device.request", `{"schema_version":1,"product_id":"acme-app","product_namespace":"acme-app","fingerprint":"`+fp+`"}`)
	if result := runJSON(t, exitOK, "lint", "-json", "-config", cfg, "-request", request); result["code"] != "LICENSE_OK" {
		t.Fatal(result)
	}
	manifest := write("batch.json", `{"items":[{"config":"config.json","request":"device.request","out":"bound.lic"},{"config":"config.json","out":"unbound.lic"}]}`)
	dst := filepath.Join(dir, "delivery")
	if summary := runJSON(t, exitOK, "batch", "-json", "-manifest", manifest, "-key", priv, "-out-dir", dst); summary["count"] != float64(2) {
		t.Fatal(summary)
	}
	verify := func(path string) map[string]any {
		t.Helper()
		result := runJSON(t, exitOK, "verify", "-json", "-license", path, "-pubkey", pub, "-product", "acme-app", "-device", fp)
		if result["protocol_version"] != float64(3) || result["algorithm"] != "ML-DSA-65" ||
			result["status"] != "valid" || result["code"] != "LICENSE_OK" || result["license_id"] == nil || result["remaining_days"] == nil {
			t.Fatal(result)
		}
		return result
	}
	old := filepath.Join(dst, "bound.lic")
	before := verify(old)
	if verify(filepath.Join(dst, "unbound.lic"))["license_id"] == before["license_id"] {
		t.Fatal("generated license IDs must differ")
	}
	next := filepath.Join(dir, "renewed.lic")
	if _, diag, exit := runCLI("renew", "-license", old, "-pubkey", pub, "-key", priv, "-key-id", "k1", "-expires-at", "2099-01-01T00:00:00Z", "-out", next); exit != exitOK {
		t.Fatal(diag)
	}
	after := verify(next)
	if after["license_id"] != before["license_id"] || after["expires_at"] != "2099-01-01T00:00:00Z" {
		t.Fatal(after)
	}
	if fail := runJSON(t, exitRuntime, "verify", "-json", "-license", next, "-pubkey", pub, "-product", "acme-app"); fail["code"] != "LICENSE_DEVICE_MISMATCH" {
		t.Fatal(fail)
	}
	diff := runJSON(t, exitOK, "diff", "-json", "-old", old, "-new", next, "-pubkey", pub)
	changes, ok := diff["changes"].([]any)
	if !ok || len(changes) == 0 {
		t.Fatal(diff)
	}
	for _, raw := range changes {
		field := raw.(map[string]any)["field"]
		if field != "issued_at" && field != "expires_at" {
			t.Fatalf("unexpected change: %v", raw)
		}
	}
}
