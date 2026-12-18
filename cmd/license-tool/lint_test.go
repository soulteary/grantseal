package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/soulteary/grantseal/v2/internal/issuer"
	"github.com/soulteary/grantseal/v2/pkg/license"
)

func writeLintFixture(t *testing.T, cfg issueConfig) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestIssueAndLintRejectInvalidConfigBeforeKeyIO(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*issueConfig)
		code license.Code
	}{
		{"invalid edition", func(c *issueConfig) { c.Edition = "pro" }, license.CodeInvalidEnum},
		{"invalid model", func(c *issueConfig) { c.LicenseType = "annual" }, license.CodeInvalidEnum},
		{"negative seats", func(c *issueConfig) { c.Limits = map[string]int64{"seats": -1} }, license.CodeInvalidLimits},
		{"invalid device mode", func(c *issueConfig) { c.DeviceBinding.Mode = "devices" }, license.CodeInvalidEnum},
		{"blank product", func(c *issueConfig) { c.ProductID = " " }, license.CodeMalformed},
		{"invalid time", func(c *issueConfig) { c.NotBefore = "2000-01-01T00:00:00Z" }, license.CodeMalformed},
		{"out of range after UTC conversion", func(c *issueConfig) {
			c.LicenseType, c.ExpiresAt = "subscription", "9999-12-31T23:59:59-01:00"
		}, license.CodeMalformed},
		{"missing expiry", func(c *issueConfig) { c.LicenseType = "subscription" }, license.CodeMalformed},
		{"invalid SemVer", func(c *issueConfig) { c.VersionConstraint.MinVersion = "1.2" }, license.CodeVersionUnsupported},
		{"inverted range", func(c *issueConfig) {
			c.VersionConstraint = versionConstraintCfg{MinVersion: "3.0.0", MaxVersion: "2.0.0"}
		}, license.CodeVersionUnsupported},
		{"envelope size", func(c *issueConfig) { c.CustomerName = strings.Repeat("A", 51*1024) }, license.CodeFileTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := issueConfig{KeyID: "k1", ProductID: "app", LicenseType: "lifetime", Edition: "basic"}
			tc.edit(&cfg)
			path := writeLintFixture(t, cfg)
			out, diagnostic, exit := runCLI("issue", "-config", path, "-key", path+".missing")
			if exit != exitUsage || out != "" || !strings.Contains(diagnostic, string(tc.code)) {
				t.Fatalf("issue exit=%d stdout=%q stderr=%q", exit, out, diagnostic)
			}
			out, diagnostic, exit = runCLI("lint", "-json", "-config", path)
			var result struct{ Status, Code string }
			if exit != exitUsage || json.Unmarshal([]byte(out), &result) != nil ||
				result.Status != "invalid" || result.Code != string(tc.code) {
				t.Fatalf("lint exit=%d stdout=%q stderr=%q", exit, out, diagnostic)
			}
		})
	}
}

func TestLintWithoutKey(t *testing.T) {
	path := writeIssueConfig(t, t.TempDir(), "k1")
	out, diagnostic, exit := runCLI("lint", "-json", "-config", path)
	var result struct {
		Status, Code string
		Warnings     []string
	}
	if exit != exitOK || diagnostic != "" || json.Unmarshal([]byte(out), &result) != nil ||
		result.Status != "valid" || result.Code != "LICENSE_OK" || len(result.Warnings) != 0 {
		t.Fatalf("lint exit=%d stdout=%q stderr=%q", exit, out, diagnostic)
	}
	out, diagnostic, exit = runCLI("lint", "-config", path, "-covered-max-version", "2.0.0")
	if exit != exitOK || diagnostic != "" || !strings.Contains(out, "without maintenance_until") {
		t.Fatalf("override exit=%d stdout=%q stderr=%q", exit, out, diagnostic)
	}
	path = writeLintFixture(t, issueConfig{
		KeyID: "a", ProductID: "app", LicenseType: "subscription", Edition: "basic",
		ExpiresAt: "2999-01-01T00:00:00Z", GracePeriodDays: 2,
		VersionConstraint: versionConstraintCfg{MaintenanceUntil: "2999-01-03T00:00:00Z"},
	})
	out, diagnostic, exit = runCLI("lint", "-config", path, "-json")
	if exit != exitOK || diagnostic != "" || json.Unmarshal([]byte(out), &result) != nil ||
		len(result.Warnings) != 2 || !strings.Contains(result.Warnings[1], "including grace") {
		t.Fatalf("warnings exit=%d stdout=%q stderr=%q", exit, out, diagnostic)
	}
	if err := cmdLint([]string{"-config", path}, failWriter{}, io.Discard); err == nil {
		t.Fatal("lint did not propagate a failed stdout write")
	}
}

func TestLintFlagsAndIO(t *testing.T) {
	path := writeIssueConfig(t, t.TempDir(), "k1")
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"lint"}, exitUsage},
		{[]string{"lint", "-json", "-help"}, exitOK},
		{[]string{"lint", "-config", path, "unexpected"}, exitUsage},
		{[]string{"issue", "-config", path, "-key", "k", "unexpected"}, exitUsage},
		{[]string{"lint", "-config", path, "-key", "k"}, exitUsage},
		{[]string{"lint", "-config", path + ".missing"}, exitRuntime},
		{[]string{"lint", "-config", path, "-request", path + ".missing"}, exitRuntime},
		{[]string{"lint", "-config", path, "-covered-max-version", "1.2"}, exitUsage},
	} {
		out, errOut, exit := runCLI(tc.args...)
		if exit != tc.want || out != "" || errOut == "" {
			t.Errorf("%v: exit=%d stdout=%q stderr=%q", tc.args, exit, out, errOut)
		}
	}
}

func TestIssueReusesPreflightTimeAndGeneratesIDs(t *testing.T) {
	dir, priv, _ := legacyTestKeyPair(t, "k1")
	keyID, req, err := loadIssueRequest(writeIssueConfig(t, dir, "k1"), "", "", license.AlgorithmEd25519)
	if err != nil {
		t.Fatal(err)
	}
	if req.IssuedAt == nil || req.LicenseID != "" || req.SerialNumber != "" {
		t.Fatal("preflight must fix the time but leave generated IDs to the issuer")
	}
	signer, err := issuer.LoadDocumentSigner(license.AlgorithmEd25519, keyID, priv)
	if err != nil {
		t.Fatal(err)
	}
	data, err := signIssueRequest(signer, req)
	if err != nil {
		t.Fatal(err)
	}
	env, err := license.ParseEnvelope(data)
	if err != nil {
		t.Fatal(err)
	}
	p, err := env.DecodePayload()
	if err != nil {
		t.Fatal(err)
	}
	if !p.IssuedAt.Equal(*req.IssuedAt) || len(p.LicenseID) != 36 || len(p.SerialNumber) != 24 {
		t.Fatal("signed timestamp or generated ID lengths differ from preflight")
	}
}
