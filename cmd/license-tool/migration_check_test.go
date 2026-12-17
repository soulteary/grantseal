package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestMigrationCheckArguments(t *testing.T) {
	m := newMigrationCase(t)
	key, pub := makeCLIKeys(t, m.dir, "next", "ml-dsa-65")
	runJSON(t, exitOK, append(m.args(), "-key", key, "-out", m.out)...)
	rev := filepath.Join(m.dir, "next.rev")
	runJSON(t, exitOK, "revoke-list", "-algorithm", "ml-dsa-65", "-key-id", "next", "-key", key,
		"-list-id", "orders", "-sequence", "4", "-ttl", "24h", "-ids", "other-id", "-out", rev, "-json")
	ring := writeKeyring(t, t.TempDir(),
		map[string]any{"key_id": "k1", "public_key": pubB64(t, m.pub)},
		map[string]any{"key_id": "next", "public_key": pubB64(t, pub)})
	base := []string{"migrate-check", "-json", "-old", m.source, "-new", m.out, "-product", m.order.ProductID, "-version", "1.4.0", "-device", m.order.DeviceBinding.DeviceIDs[0]}
	add := func(extra ...string) []string { return append(append([]string{}, base...), extra...) }
	flags := []string{"-revocation", rev, "-revocation-list-id", "orders", "-min-revocation-sequence", "4"}
	runJSON(t, exitUsage, add("-keyring", ring)...)
	runJSON(t, exitUsage, add(flags...)...)
	runJSON(t, exitUsage, append(add(flags...), "-pubkey", m.pub)...)
	base = append(base, flags...)
	base = append(base, "-keyring", ring)
	if out, err := callCmd(cmdCheckMigration, base[2:]); err != nil || !strings.Contains(out, "checks passed") {
		t.Fatal(out, err)
	}
	for _, extra := range [][]string{
		{"-invalid"},
		{"extra"},
		{"-policy", "unknown"},
		{"-policy", "legacy-compatible"},
		{"-policy", "legacy-only"},
		{"-policy-file", ""},
		{"-min-revocation-sequence", "1"},
		{"-revocation-list-id", "other"},
	} {
		runJSON(t, exitUsage, add(extra...)...)
	}
	for _, tc := range []struct {
		flag, value string
		exit        int
	}{
		{"-old", "", exitUsage},
		{"-new", "", exitUsage},
		{"-product", " ", exitUsage},
		{"-revocation", "", exitUsage},
		{"-revocation-list-id", "", exitUsage},
		{"-revocation-list-id", " orders", exitUsage},
		{"-min-revocation-sequence", "0", exitUsage},
		{"-min-revocation-sequence", "-1", exitUsage},
		{"-min-revocation-sequence", "18446744073709551616", exitUsage},
		{"-old", m.dir, exitRuntime},
		{"-new", m.dir, exitRuntime},
		{"-revocation", m.dir, exitRuntime},
		{"-device", "opaque:acme:wrong", exitRuntime},
		{"-version", "99.9.0", exitRuntime},
	} {
		args := add()
		for i, v := range args {
			if v == tc.flag {
				args[i+1] = tc.value
				break
			}
		}
		runJSON(t, tc.exit, args...)
	}
	verify := []string{"verify", "-json", "-license", m.out, "-keyring", ring, "-product", m.order.ProductID}
	for _, extra := range [][]string{
		{"-revocation-list-id", "orders", "-min-revocation-sequence", "4"},
		{"-revocation", rev, "-min-revocation-sequence", "4"},
		{"-revocation", rev, "-revocation-list-id", "orders"},
	} {
		runJSON(t, exitUsage, append(verify, extra...)...)
	}
}
