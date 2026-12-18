package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

func supportsCheckpoints() bool {
	switch runtime.GOOS {
	case "darwin", "dragonfly", "freebsd", "illumos", "linux", "netbsd", "openbsd", "windows", "android", "ios":
		return true
	}
	return false
}

func checkpointBytes(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The CLI must remember the latest signed list even if the caller keeps
// supplying the original deployment floor. A migration check only observes it.
func TestCLIRevocationCheckpoint(t *testing.T) {
	if !supportsCheckpoints() {
		t.Skip("checkpoint locking unavailable")
	}
	m := newMigrationCase(t)
	key, pub := makeCLIKeys(t, m.dir, "next", "ml-dsa-65")
	runJSON(t, exitOK, append(m.args(), "-key", key, "-out", m.out)...)
	state := filepath.Join(m.dir, "orders.state")
	publish := func(seq int, ids string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "list.rev")
		runJSON(t, exitOK, "revoke-list", "-json", "-key-id", "next", "-key", key,
			"-algorithm", "ml-dsa-65", "-sequence", strconv.Itoa(seq), "-list-id", "orders",
			"-ttl", "24h", "-ids", ids, "-out", path)
		return path
	}
	first := publish(4, "other")
	second := publish(5, "other")
	conflict := publish(5, "other,different")
	revoked := publish(6, "other,"+m.order.LicenseID)
	check := func(cmd, mode, list, floor, want, saved string) {
		t.Helper()
		args := []string{
			cmd, "-json", "-product", m.order.ProductID, "-version", "1.4.0",
			"-device", m.order.DeviceBinding.DeviceIDs[0], "-policy", "require-post-quantum",
			"-pubkey", "k1=" + m.pub, "-pubkey", "next=" + pub,
			"-revocation", list, "-revocation-list-id", "orders", "-min-revocation-sequence", floor, mode, state,
		}
		if cmd == "migrate-check" {
			args = append(args, "-old", m.source, "-new", m.out)
		} else {
			args = append(args, "-license", m.out)
		}
		exit := exitRuntime
		switch want {
		case "LICENSE_OK":
			exit = exitOK
		case "CLI_USAGE":
			exit = exitUsage
		}
		result := runJSON(t, exit, args...)
		if result["code"] != want || (exit != exitOK && (result["status"] != "invalid" || result["license_id"] != nil)) {
			t.Fatalf("%s expected %s, got %v", cmd, want, result)
		}
		if !bytes.Equal(checkpointBytes(t, state), checkpointBytes(t, saved)) {
			t.Fatalf("%s did not preserve the expected signed list", cmd)
		}
	}
	const update = "-revocation-state"
	check("verify", "-init-revocation-state", first, "4", "LICENSE_OK", first)
	check("verify", update, state, "4", "LICENSE_REVOCATION_STATE_INTEGRITY_FAILURE", first)
	lock, err := acquireRevocationLock(state, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"migrate-check", "verify"} {
		check(cmd, update, second, "4", "LICENSE_REVOCATION_STATE_INTEGRITY_FAILURE", first)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	check("migrate-check", "-init-revocation-state", second, "4", "CLI_USAGE", first)
	check("verify", "-init-revocation-state", second, "4", "LICENSE_REVOCATION_STATE_INTEGRITY_FAILURE", first)
	check("migrate-check", update, second, "5", "LICENSE_OK", first)
	check("verify", update, second, "6", "LICENSE_REVOCATION_STALE", first)
	broken := filepath.Join(m.dir, "broken.rev")
	if err := os.WriteFile(broken, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	check("verify", update, broken, "4", "LICENSE_MALFORMED", first)
	check("verify", update, second, "5", "LICENSE_OK", second)

	// Equivalent envelope whitespace must neither cause a conflict nor
	// replace the original bytes when the signed payload is unchanged.
	same := filepath.Join(m.dir, "same.rev")
	if err := os.WriteFile(same, append(checkpointBytes(t, second), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"verify", "migrate-check"} {
		check(cmd, update, same, "4", "LICENSE_OK", second)
		check(cmd, update, first, "4", "LICENSE_REVOCATION_STALE", second)
		check(cmd, update, conflict, "4", "LICENSE_REVOCATION_ROLLBACK", second)
	}
	check("migrate-check", update, revoked, "4", "LICENSE_REVOKED", second)
	check("verify", update, revoked, "4", "LICENSE_REVOKED", revoked)
	check("verify", update, second, "4", "LICENSE_REVOCATION_STALE", revoked)
}

func TestCLIRevocationCheckpointTrust(t *testing.T) {
	if !supportsCheckpoints() {
		t.Skip("checkpoint locking unavailable")
	}
	m := newMigrationCase(t)
	state := filepath.Join(m.dir, "saved.rev")
	next := filepath.Join(m.dir, "current-4.rev")
	publish := func(id, path string) {
		t.Helper()
		runJSON(t, exitOK, "revoke-list", "-json", "-algorithm", "ed25519", "-key-id", "k1", "-key", m.key,
			"-sequence", "4", "-list-id", id, "-ttl", "24h", "-ids", "other", "-out", path)
	}
	publish("orders", next)
	base := []string{
		"verify", "-json", "-policy", "legacy-only", "-license", m.source, "-pubkey", m.pub, "-product", m.order.ProductID,
		"-version", "1.4.0", "-device", m.order.DeviceBinding.DeviceIDs[0],
	}
	flags := []string{"-revocation", next, "-revocation-list-id", "orders", "-min-revocation-sequence", "3"}
	usage := func(extra ...string) {
		t.Helper()
		if r := runJSON(t, exitUsage, append(base, extra...)...); r["code"] != "CLI_USAGE" {
			t.Fatal(r)
		}
	}
	for _, mode := range []string{"-init-revocation-state", "-revocation-state"} {
		usage(mode, state)
		usage(mode, state, "-revocation", next)
		usage(append(flags, mode, "")...)
		usage(append(flags, mode, " ")...)
		usage(append(flags, mode, state, mode, state)...)
	}
	usage(append(flags, "-init-revocation-state", state, "-revocation-state", state)...)
	usage(append(flags, "-revocation-state", state, "-init-revocation-state", state)...)
	args := append(append(base, flags...), "-revocation-state", state)
	reject := func() {
		t.Helper()
		if r := runJSON(t, exitRuntime, args...); r["code"] != "LICENSE_REVOCATION_STATE_INTEGRITY_FAILURE" {
			t.Fatal(r)
		}
	}
	reject()
	stale := append(base, "-revocation", m.list, "-revocation-list-id", "orders",
		"-min-revocation-sequence", "4", "-init-revocation-state", state)
	if r := runJSON(t, exitRuntime, stale...); r["code"] != "LICENSE_REVOCATION_STALE" {
		t.Fatal(r)
	}
	if _, err := os.Stat(state); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing state was silently initialized")
	}
	// Once both files exist, an oversized or missing checkpoint must
	// still fail with the lock sidecar intact.
	runJSON(t, exitOK, append(append(base, flags...), "-init-revocation-state", state)...)
	if err := os.Truncate(state, license.MaxRevocationFileSize+1); err != nil {
		t.Fatal(err)
	}
	reject()
	if info, err := os.Stat(state); err != nil || info.Size() != license.MaxRevocationFileSize+1 {
		t.Fatal("oversized state was replaced", err)
	}
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	reject()
	wrong := filepath.Join(m.dir, "wrong.rev")
	publish("another", wrong)
	_, other, _ := legacyTestKeyPair(t, "other")
	m.publish(t, other, "other", license.AlgorithmEd25519, timeNow(), "other")
	for _, data := range [][]byte{[]byte("{"), checkpointBytes(t, wrong), checkpointBytes(t, m.list)} {
		if err := os.WriteFile(state, data, 0o600); err != nil {
			t.Fatal(err)
		}
		reject()
		if !bytes.Equal(data, checkpointBytes(t, state)) {
			t.Fatal("untrusted state was overwritten")
		}
	}
	// An expired, still trusted checkpoint can establish history. Only the
	// incoming signed list needs to be current.
	m.publish(t, m.key, "k1", license.AlgorithmEd25519, timeNow().Add(-2*time.Hour), "other")
	if err := os.WriteFile(state, checkpointBytes(t, m.list), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Run("failed replacement", func(t *testing.T) {
		saved := fsRename
		t.Cleanup(func() { fsRename = saved })
		attempted := false
		fsRename = func(_, dst string) error {
			attempted = dst == state
			return os.ErrPermission
		}
		r := runJSON(t, exitRuntime, args...)
		if !attempted || r["code"] != "LICENSE_REVOCATION_STATE_INTEGRITY_FAILURE" ||
			!bytes.Equal(checkpointBytes(t, state), checkpointBytes(t, m.list)) {
			t.Fatal("failed replacement did not retain the prior signed list", r)
		}
	})
	runJSON(t, exitOK, args...)
	if !bytes.Equal(checkpointBytes(t, state), checkpointBytes(t, next)) {
		t.Fatal("expired checkpoint was not advanced")
	}
}
