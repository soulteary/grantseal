package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/soulteary/grantseal/v2/internal/issuer"
	"github.com/soulteary/grantseal/v2/pkg/fingerprint"
	"github.com/soulteary/grantseal/v2/pkg/license"
)

func writeBatchFixture(t *testing.T, dir, name string, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestBatchRoundTrip(t *testing.T) {
	dir, key, pub := newTestKeyPair(t, "k1")
	writeIssueConfig(t, dir, "k1")
	device := "fp:v2:sha256:" + strings.Repeat("a", 64)
	writeBatchFixture(t, dir, "device.request", fingerprint.DeviceRequest{
		SchemaVersion: 1, ProductID: "prod-1", ProductNamespace: "prod-1", Fingerprint: device,
	})
	path := writeBatchFixture(t, dir, "manifest.json", map[string]any{"items": []batchItem{
		{Config: "issue-config.json", Request: "device.request", Out: "bound.lic"},
		{Config: "issue-config.json", Out: "unbound.lic"},
	}})
	outDir := filepath.Join(dir, "deliveries")
	args := []string{"batch", "-manifest", path, "-key", key, "-out-dir", outDir, "-json"}
	out, stderr, code := runCLI(args...)
	if code != exitOK {
		t.Fatalf("batch: %d %s", code, stderr)
	}
	var summary struct {
		Status string   `json:"status"`
		Code   string   `json:"code"`
		Count  int      `json:"count"`
		Dir    string   `json:"out_dir"`
		Files  []string `json:"files"`
	}
	if err := json.Unmarshal([]byte(out), &summary); err != nil {
		t.Fatal(err)
	}
	if summary.Status != "issued" || summary.Code != "LICENSE_OK" || summary.Count != 2 ||
		summary.Dir != outDir || !slices.Equal(summary.Files, []string{"bound.lic", "unbound.lic"}) {
		t.Fatalf("unexpected summary: %s", out)
	}
	for i, file := range summary.Files {
		verify := []string{"verify", "-license", filepath.Join(outDir, file), "-pubkey", pub, "-product", "prod-1"}
		if i == 0 {
			if _, _, code := runCLI(verify...); code != exitRuntime {
				t.Fatal("device-bound item accepted without a device")
			}
			verify = append(verify, "-device", device)
		}
		if out, stderr, code := runCLI(verify...); code != exitOK {
			t.Fatalf("verify %s: %s %s", file, out, stderr)
		}
	}
	if out, stderr, code := runCLI(args...); code != exitRuntime || !json.Valid([]byte(out)) || !strings.Contains(stderr, "already exists") {
		t.Fatalf("repeat batch %d %s %s", code, out, stderr)
	}
}

func TestBatchPreflight(t *testing.T) {
	dir := t.TempDir()
	writeIssueConfig(t, dir, "k1")
	cfg := issueConfig{KeyID: "k1", ProductID: "prod-1", Edition: "basic", LicenseType: "lifetime", LicenseID: "lic-1"}
	writeBatchFixture(t, dir, "explicit.json", cfg)
	cfg.KeyID = "k2"
	writeBatchFixture(t, dir, "other.json", cfg)
	one := batchItem{Config: "issue-config.json", Out: "one.lic"}
	for _, tc := range []struct {
		name  string
		items []batchItem
		want  string
	}{
		{"empty", nil, "1 to 1000"},
		{"too many", make([]batchItem, maxBatchItems+1), "1 to 1000"},
		{"empty name", []batchItem{{Config: one.Config}}, "filename"},
		{"relative output", []batchItem{{Config: one.Config, Out: "../one.lic"}}, "filename"},
		{"subdirectory", []batchItem{{Config: one.Config, Out: "dir/one.lic"}}, "filename"},
		{"backslash", []batchItem{{Config: one.Config, Out: `dir\one.lic`}}, "filename"},
		{"control", []batchItem{{Config: one.Config, Out: "one\n.lic"}}, "filename"},
		{"duplicate", []batchItem{one, {Config: one.Config, Out: "ONE.lic"}}, "duplicate output"},
		{"missing config", []batchItem{{Out: one.Out}}, "relative"},
		{"nonlocal config", []batchItem{{Config: "../other.json", Out: one.Out}}, "relative"},
		{"nonlocal request", []batchItem{{Config: one.Config, Request: "../request", Out: one.Out}}, "relative"},
		{"mixed keys", []batchItem{one, {Config: "other.json", Out: "other.lic"}}, "same key_id"},
		{"duplicate ids", []batchItem{{Config: "explicit.json", Out: one.Out}, {Config: "explicit.json", Out: "other.lic"}}, "duplicate license_id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeBatchFixture(t, dir, "manifest.json", map[string]any{"items": tc.items})
			outDir := filepath.Join(dir, "out")
			// A missing key must not mask a bad manifest, even on a later item.
			out, stderr, code := runCLI("batch", "-manifest", path, "-key", filepath.Join(dir, "missing"), "-out-dir", outDir)
			if code != exitUsage || out != "" || !strings.Contains(stderr, tc.want) {
				t.Fatalf("exit %d: stdout %q stderr %q", code, out, stderr)
			}
			if _, err := os.Stat(outDir); !os.IsNotExist(err) {
				t.Fatalf("unexpected output: %v", err)
			}
		})
	}
}

func TestBatchCommands(t *testing.T) {
	dir, key, _ := newTestKeyPair(t, "k1")
	writeIssueConfig(t, dir, "k1")
	path := writeBatchFixture(t, dir, "manifest.json", map[string]any{
		"items": []batchItem{{Config: "issue-config.json", Out: "ok.lic"}},
	})
	bad := writeBatchFixture(t, dir, "bad.json", map[string]any{"unknown": true})
	target := filepath.Join(dir, "out")
	missing := filepath.Join(dir, "missing")
	for _, tc := range []struct {
		args []string
		code int
	}{
		{nil, exitUsage},
		{[]string{"-force"}, exitUsage},
		{[]string{"extra"}, exitUsage},
		{[]string{"-manifest", bad, "-key", key, "-out-dir", target}, exitUsage},
		{[]string{"-manifest", missing, "-key", key, "-out-dir", target}, exitRuntime},
		{[]string{"-manifest", path, "-key", missing, "-out-dir", target}, exitRuntime},
		{[]string{"-manifest", path, "-key", key, "-out-dir", filepath.Join(missing, "out")}, exitRuntime},
		{[]string{"-manifest", path, "-key", key, "-out-dir", filepath.Join(path, "out")}, exitRuntime},
		{[]string{"-manifest", path, "-key", key, "-out-dir", dir}, exitRuntime},
	} {
		_, stderr, code := runCLI(append([]string{"batch"}, tc.args...)...)
		if code != tc.code {
			t.Fatalf("%v: got exit %d, want %d, stderr %q", tc.args, code, tc.code, stderr)
		}
	}
	out, err := callCmd(cmdBatch, []string{"-manifest", path, "-key", key, "-out-dir", target})
	if err != nil || !strings.Contains(out, target) {
		t.Fatalf("text summary: %q %v", out, err)
	}
}

func TestBatchStagingFailure(t *testing.T) {
	dir, key, _ := newTestKeyPair(t, "k1")
	writeIssueConfig(t, dir, "k1")
	path := writeBatchFixture(t, dir, "manifest.json", map[string]any{"items": []batchItem{
		{Config: "issue-config.json", Out: "one.lic"},
		{Config: "issue-config.json", Out: "two.lic"},
	}})
	id, jobs, err := prepareBatch(path, license.AlgorithmEd25519)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := issuer.LoadDocumentSigner(license.AlgorithmEd25519, id, key)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "out")
	checkCleanup := func(t *testing.T) {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.IsDir() {
				t.Fatalf("directory left behind: %s", e.Name())
			}
		}
	}
	t.Run("sign", func(t *testing.T) {
		bad := slices.Clone(jobs)
		bad[1].req.ProductID = ""
		if _, err := publishBatch(target, signer, bad); err == nil || !strings.Contains(err.Error(), "sign item 2") {
			t.Fatalf("unexpected error: %v", err)
		}
		checkCleanup(t)
	})
	t.Run("write", func(t *testing.T) {
		orig := fsOpenFile
		t.Cleanup(func() { fsOpenFile = orig })
		fsOpenFile = func(name string, flags int, perm os.FileMode) (*os.File, error) {
			if filepath.Base(name) == jobs[1].out {
				return nil, io.ErrShortWrite
			}
			return orig(name, flags, perm)
		}
		if _, err := publishBatch(target, signer, jobs); !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("unexpected error: %v", err)
		}
		checkCleanup(t)
	})
	t.Run("rename", func(t *testing.T) {
		orig := fsRename
		t.Cleanup(func() { fsRename = orig })
		fsRename = func(string, string) error { return os.ErrPermission }
		if _, err := publishBatch(target, signer, jobs); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("unexpected error: %v", err)
		}
		checkCleanup(t)
	})
	t.Run("parent sync", func(t *testing.T) {
		orig, origOS := fsOpen, runtimeGOOS
		t.Cleanup(func() { fsOpen, runtimeGOOS = orig, origOS })
		fsOpen = func(name string) (*os.File, error) {
			if name == dir {
				runtimeGOOS = "linux"
				return nil, os.ErrPermission
			}
			return orig(name)
		}
		if _, err := publishBatch(target, signer, jobs); !errors.Is(err, os.ErrPermission) || !strings.Contains(err.Error(), "directory published") {
			t.Fatalf("unexpected error: %v", err)
		}
		entries, err := os.ReadDir(target)
		if err != nil || len(entries) != len(jobs) {
			t.Fatalf("published files: %v %v", entries, err)
		}
	})
}
