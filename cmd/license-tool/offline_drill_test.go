package main

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// Exercise a maintenance visit with separate license and list issuers.
// The device only gets public keys, the trusted policy and signed documents.
func TestOfflineMigrationDrill(t *testing.T) {
	m := newMigrationCase(t)
	preserve := func(paths ...string) {
		t.Helper()
		for _, path := range paths {
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				after, err := os.ReadFile(path)
				if err != nil || sha256.Sum256(after) != sha256.Sum256(before) {
					t.Errorf("input changed: %s", path)
				}
			})
		}
	}
	preserve(m.source, m.pub, m.ledger, m.list)
	key, pub := makeCLIKeys(t, m.dir, "next", "ml-dsa-65")
	r1, pub1 := makeCLIKeys(t, m.dir, "r1", "ml-dsa-65")
	r2, pub2 := makeCLIKeys(t, m.dir, "r2", "ml-dsa-65")
	runJSON(t, exitOK, append(m.args(), "-dry-run")...)
	runJSON(t, exitOK, append(m.args(), "-key", key, "-out", m.out)...)

	policy := filepath.Join(m.dir, "policy.json")
	const strict = `{"mode":"require-post-quantum","min_protocol_version":3,"allowed_algorithms":["ml-dsa-65"]}`
	if err := os.WriteFile(policy, []byte(strict), 0o600); err != nil {
		t.Fatal(err)
	}
	first := writeKeyring(t, t.TempDir(), map[string]any{"key_id": "r1", "public_key": pubB64(t, pub1)})
	overlap := writeKeyring(t, t.TempDir(),
		map[string]any{"key_id": "r1", "public_key": pubB64(t, pub1)},
		map[string]any{"key_id": "r2", "public_key": pubB64(t, pub2)})
	rotated := writeKeyring(t, t.TempDir(),
		map[string]any{"key_id": "r1", "public_key": pubB64(t, pub1), "revoked": true},
		map[string]any{"key_id": "r2", "public_key": pubB64(t, pub2)})
	preserve(m.out, pub, first, overlap, rotated, policy)

	type publication struct {
		path, keyID string
		sequence    int
	}
	publish := func(id, private, listID string, seq int, revoked string) publication {
		t.Helper()
		list := filepath.Join(m.dir, id+"-"+listID+"-"+strconv.Itoa(seq)+".rev")
		runJSON(t, exitOK, "revoke-list", "-json", "-algorithm", "ml-dsa-65", "-key-id", id,
			"-key", private, "-list-id", listID, "-sequence", strconv.Itoa(seq), "-ttl", "24h", "-ids", revoked, "-out", list)
		preserve(list)
		return publication{list, id, seq}
	}
	current := publish("r1", r1, "orders", 4, "other-id")
	unrelated := publish("r1", r1, "another-product", 5, "other-id")
	replacement := publish("r2", r2, "orders", 5, "other-id")
	revoked := publish("r2", r2, "orders", 6, "other-id,"+m.order.LicenseID)

	// The sequence floor comes from trusted deployment settings. Advance it
	// after accepting an update, even if an older list has not yet expired.
	check := func(cmd, file, ring string, list publication, floor int, want string, state ...string) {
		t.Helper()
		args := []string{
			cmd, "-json", "-product", m.order.ProductID, "-version", "1.4.0",
			"-device", m.order.DeviceBinding.DeviceIDs[0], "-policy-file", policy,
			"-pubkey", "k1=" + m.pub, "-pubkey", "next=" + pub,
			"-revocation-keyring", ring, "-revocation", list.path,
			"-revocation-list-id", "orders", "-min-revocation-sequence", strconv.Itoa(floor),
		}
		if cmd == "migrate-check" {
			args = append(args, "-old", m.source, "-new", file)
		} else {
			args = append(args, "-license", file)
		}
		exit := exitRuntime
		if want == "LICENSE_OK" {
			exit = exitOK
		}
		result := runJSON(t, exit, append(args, state...)...)
		if result["code"] != want {
			t.Fatalf("%s: expected %s, got %v", cmd, want, result)
		}
		if exit != exitOK {
			if result["status"] != "invalid" || result["license_id"] != nil {
				t.Fatalf("rejected input exposed a success result: %v", result)
			}
			return
		}
		if result["license_id"] != m.order.LicenseID || result["key_id"] != "next" ||
			result["protocol_version"] != float64(3) || result["algorithm"] != "ML-DSA-65" {
			t.Fatalf("unexpected license identity: %v", result)
		}
		if cmd == "migrate-check" {
			info, ok := result["revocation"].(map[string]any)
			if !ok || result["status"] != "ready" || info["list_id"] != "orders" || info["sequence"] != float64(list.sequence) ||
				info["key_id"] != list.keyID || info["algorithm"] != "ML-DSA-65" {
				t.Fatalf("missing migration evidence: %v", result)
			}
		}
	}

	check("migrate-check", m.out, first, current, 4, "LICENSE_OK")
	check("verify", m.out, first, current, 4, "LICENSE_OK")
	check("verify", m.source, first, current, 4, "LICENSE_SIGNATURE_POLICY")
	for _, cmd := range []string{"migrate-check", "verify"} {
		check(cmd, m.out, first, unrelated, 4, "LICENSE_REVOCATION_LIST_MISMATCH")
		check(cmd, m.out, first, current, 5, "LICENSE_REVOCATION_STALE")
		check(cmd, m.out, rotated, current, 4, "LICENSE_KEY_REVOKED")
		check(cmd, m.out, rotated, replacement, 4, "LICENSE_OK")
		check(cmd, m.out, rotated, revoked, 5, "LICENSE_REVOKED")
		check(cmd, m.out, rotated, replacement, 6, "LICENSE_REVOCATION_STALE")
	}

	if !supportsCheckpoints() {
		return
	}
	// Rotate the list signer before retiring the previous public key.
	// The old checkpoint is authenticated again under the active policy.
	saved := filepath.Join(m.dir, "orders.state")
	check("verify", m.out, first, current, 4, "LICENSE_OK", "-init-revocation-state", saved)
	for _, cmd := range []string{"migrate-check", "verify"} {
		check(cmd, m.out, rotated, replacement, 4, "LICENSE_REVOCATION_STATE_INTEGRITY_FAILURE", "-revocation-state", saved)
		check(cmd, m.out, overlap, replacement, 5, "LICENSE_OK", "-revocation-state", saved)
	}
	check("verify", m.out, rotated, replacement, 5, "LICENSE_OK", "-revocation-state", saved)
	check("verify", m.out, rotated, revoked, 5, "LICENSE_REVOKED", "-revocation-state", saved)
	check("verify", m.out, rotated, replacement, 5, "LICENSE_REVOCATION_STALE", "-revocation-state", saved)
}
