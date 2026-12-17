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
