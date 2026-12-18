package main

import (
	"bytes"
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

func collectTestRequest(product, namespace string) (fingerprint.DeviceRequest, error) {
	return fingerprint.DeviceRequest{
		SchemaVersion:    1,
		ProductID:        product,
		ProductNamespace: namespace,
		Fingerprint:      "fp:v2:sha256:" + strings.Repeat("7", 64),
	}, nil
}

func TestRequestWorkflow(t *testing.T) {
	var out bytes.Buffer
	args := []string{"-product", "prod-1", "-namespace", "custom"}
	if err := runRequest(args, &out, io.Discard, collectTestRequest); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"product_namespace": "custom"`) {
		t.Fatal("namespace missing")
	}

	dir, priv, pub := newTestKeyPair(t, "k1")
	path := filepath.Join(dir, "device.request")
	args = append(args, "-out", path)
	if err := runRequest(args, failWriter{}, io.Discard, collectTestRequest); err != nil {
		t.Fatal(err)
	}
	if err := runRequest(args, io.Discard, io.Discard, collectTestRequest); err == nil {
		t.Fatal("request overwrote an existing file")
	}
	if err := runRequest(append(args, "-force"), io.Discard, io.Discard, collectTestRequest); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != strings.TrimSpace(out.String()) {
		t.Fatalf("stdout/file mismatch: %v", err)
	}
	cfg := writeIssueConfig(t, dir, "k1")
	lic := filepath.Join(dir, "customer.lic")
	if _, err := callCmd(cmdIssue, []string{"-config", cfg, "-key", priv, "-request", path, "-out", lic}); err != nil {
		t.Fatal(err)
	}
	verify := []string{"-license", lic, "-product", "prod-1", "-pubkey", pub}
	if _, err := callCmd(cmdVerify, verify); err == nil {
		t.Fatal("license should require the requested device")
	}
	testReq, _ := collectTestRequest("prod-1", "custom")
	if _, err := callCmd(cmdVerify, append(verify, "-device", testReq.Fingerprint)); err != nil {
		t.Fatal(err)
	}
}

func TestRequestErrors(t *testing.T) {
	for _, args := range [][]string{
		{}, {"-bad-flag"}, {"-product", " "}, {"-product", "app", "extra"},
	} {
		_, err := callCmd(cmdRequest, args)
		var usage *usageError
		if !errors.As(err, &usage) {
			t.Errorf("args %q: want usage error, got %v", args, err)
		}
	}
	args := []string{"-product", "app"}
	noDevice := func(string, string) (fingerprint.DeviceRequest, error) {
		return fingerprint.DeviceRequest{}, fingerprint.ErrInsufficientInfo
	}
	if err := runRequest(args, io.Discard, io.Discard, noDevice); !errors.Is(err, fingerprint.ErrInsufficientInfo) {
		t.Fatalf("missing device information: %v", err)
	}
	if err := runRequest(args, failWriter{}, io.Discard, collectTestRequest); err == nil {
		t.Fatal("failed stdout write must be reported")
	}
	if err := runRequest([]string{"-product", strings.Repeat("x", license.MaxLicenseFileSize)}, io.Discard, io.Discard, collectTestRequest); err == nil {
		t.Fatal("oversized request must fail")
	}
}

func TestBindDeviceRequestErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device.request")
	req := issuer.IssueRequest{ProductID: "app"}
	if err := bindDeviceRequest(&req, ""); err != nil {
		t.Fatal(err)
	}
	if err := bindDeviceRequest(&req, path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing request: %v", err)
	}
	input := `{"schema_version":1,"product_id":"app","product_namespace":"app","fingerprint":"fp:v2:sha256:` + strings.Repeat("a", 64) + `"}`
	for _, invalid := range []string{
		input + "{}",
		`{"features":[],` + input[1:],
		`{"product_id":"app",` + input[1:],
		strings.Replace(input, "app", "other", 1),
		strings.Replace(input, "sha256", "unknown", 1),
	} {
		if err := os.WriteFile(path, []byte(invalid), 0o600); err != nil {
			t.Fatal(err)
		}
		var usage *usageError
		if err := bindDeviceRequest(&req, path); !errors.As(err, &usage) {
			t.Fatalf("expected usage error: %v", err)
		}
		if req.DeviceBinding.Mode != "" || len(req.DeviceBinding.DeviceIDs) != 0 {
			t.Fatal("invalid request changed the existing configuration")
		}
	}
	for _, mode := range []license.DeviceMode{license.DeviceModeNone, license.DeviceModeMulti} {
		binding := license.DeviceBinding{Mode: mode, DeviceIDs: []string{"opaque:id:test"}}
		req.DeviceBinding = binding
		err := bindDeviceRequest(&req, path)
		if err == nil || !strings.Contains(err.Error(), "cannot replace") {
			t.Fatalf("existing binding must cause a conflict: %v", err)
		}
		if req.DeviceBinding.Mode != mode || !slices.Equal(req.DeviceBinding.DeviceIDs, []string{"opaque:id:test"}) {
			t.Fatalf("existing binding must be preserved: %v", err)
		}
	}
}

func TestRequestJSONOutput(t *testing.T) {
	var out bytes.Buffer
	args := []string{"-product", "app", "-namespace", "app", "-out", filepath.Join(t.TempDir(), "app.request"), "-json"}
	if err := runRequest(args, &out, io.Discard, collectTestRequest); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"status":"unsigned"`) || strings.Contains(out.String(), "fingerprint") {
		t.Fatal("expected unsigned request summary without device identifier")
	}
}
