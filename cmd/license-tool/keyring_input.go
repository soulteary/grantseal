package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

// keyringFileEntry requires key_id and public_key. The latter is a Base64URL
// Ed25519 key or a tagged v3 key. Keys are enabled by default. A revoked or
// disabled key cannot verify documents. The optional RFC3339 not_before and
// not_after fields limit the issuance window.
type keyringFileEntry struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
	Enabled   *bool  `json:"enabled,omitempty"`
	Revoked   bool   `json:"revoked,omitempty"`
	NotBefore string `json:"not_before,omitempty"`
	NotAfter  string `json:"not_after,omitempty"`
}

// keyringFile is the top-level schema of a -keyring JSON file.
type keyringFile struct {
	Keys []keyringFileEntry `json:"keys"`
}

// pubkeyFlags collects repeated -pubkey values. Verify accepts bare paths or
// keyID=path. Migrate-check requires an explicit ID for each path.
type pubkeyFlags struct {
	values []string
}

func (p *pubkeyFlags) String() string { return strings.Join(p.values, ",") }

func (p *pubkeyFlags) Set(v string) error {
	p.values = append(p.values, v)
	return nil
}

// pubkeySpec is a parsed -pubkey value: an explicit keyID (empty for the bare
// `-pubkey path` form) and the file path.
type pubkeySpec struct {
	keyID string
	path  string
}

// parsePubkeyValue treats the first '=' as a separator only if it follows a
// nonempty ID without path separators. Use ./a=b to pass a bare file named a=b.
func parsePubkeyValue(v string) (pubkeySpec, error) {
	if i := strings.IndexByte(v, '='); i >= 0 {
		keyID := v[:i]
		path := v[i+1:]
		if keyID != "" && !strings.ContainsAny(keyID, "/\\") {
			if path == "" {
				return pubkeySpec{}, usageErrorf("verify: -pubkey %q has an empty path (want keyID=path)", v)
			}
			return pubkeySpec{keyID: keyID, path: path}, nil
		}
	}
	if v == "" {
		return pubkeySpec{}, usageErrorf("verify: empty -pubkey value")
	}
	return pubkeySpec{path: v}, nil
}

// buildVerifyKeyRing combines -pubkey values and an optional JSON keyring.
// Bare paths need a defaultKeyID. Duplicate IDs across any sources are rejected.
func buildVerifyKeyRing(pubkeys []string, keyringPath, defaultKeyID string) (*license.KeyRing, error) {
	ring := license.NewKeyRing()
	if keyringPath != "" {
		loaded, err := loadKeyringFile(keyringPath)
		if err != nil {
			return nil, err
		}
		ring = loaded
	}
	seen := make(map[string]bool)
	for _, keyID := range ring.KeyIDs() {
		seen[keyID] = true
	}
	for _, raw := range pubkeys {
		spec, err := parsePubkeyValue(raw)
		if err != nil {
			return nil, err
		}
		pubB64, err := readPublicKeyFile(spec.path)
		if err != nil {
			return nil, err
		}
		kid := spec.keyID
		if kid == "" {
			kid = defaultKeyID
			if kid == "" {
				return nil, usageErrorf("verify: cannot derive key_id for -pubkey %q (pass keyID=path or -key-id)", spec.path)
			}
		}
		if seen[kid] {
			return nil, usageErrorf("verify: duplicate key_id %q in keyring input", kid)
		}
		if err := ring.AddEncodedKey(license.KeyEntry{KeyID: kid, Enabled: true}, pubB64); err != nil {
			return nil, err
		}
		seen[kid] = true
	}
	if len(seen) == 0 {
		return nil, usageErrorf("verify: no verification keys provided (-pubkey and/or -keyring)")
	}
	return ring, nil
}

// encoding/json matches struct fields case-insensitively and silently
// accepts nulls. In a keyring, either can accidentally undo a kill switch.
// Require exact key names and explicit values when a field is present.
func checkKeyringFields(data []byte) error {
	var root map[string][]map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil || len(root) != 1 || root["keys"] == nil {
		return license.ErrMalformed
	}
	for _, fields := range root["keys"] {
		for name, raw := range fields {
			switch name {
			case "key_id", "public_key", "enabled", "revoked", "not_before", "not_after":
				if string(raw) == "null" {
					return license.ErrMalformed
				}
			default:
				return license.ErrMalformed
			}
		}
	}
	return nil
}

// loadKeyringFile assembles a public-only ring from JSON, validating each
// entry (non-empty key_id, encoded verification key,
// RFC3339 windows). It uses the same bounded, strict-JSON reader as the rest of
// the CLI so an oversized or malformed keyring is rejected before use.
func loadKeyringFile(path string) (*license.KeyRing, error) {
	data, err := readFileBounded(path, "keyring", license.MaxLicenseFileSize)
	if err != nil {
		return nil, fmt.Errorf("verify: %w", err)
	}
	var kf keyringFile
	if derr := license.DecodeStrictJSON(data, &kf, license.MaxLicenseFileSize); derr != nil {
		return nil, &usageError{msg: "verify: parse keyring", err: derr}
	}
	if len(kf.Keys) == 0 {
		return nil, usageErrorf("verify: keyring %q contains no keys", path)
	}
	if err := checkKeyringFields(data); err != nil {
		return nil, &usageError{msg: "verify: invalid keyring field", err: err}
	}
	ring := license.NewKeyRing()
	seen := make(map[string]bool)
	for i, fe := range kf.Keys {
		if fe.KeyID == "" {
			return nil, usageErrorf("verify: keyring entry %d has an empty key_id", i)
		}
		if seen[fe.KeyID] {
			return nil, usageErrorf("verify: duplicate key_id %q in keyring input", fe.KeyID)
		}
		seen[fe.KeyID] = true
		nb, derr := parseOptTime(fe.NotBefore)
		if derr != nil {
			return nil, &usageError{msg: fmt.Sprintf("verify: keyring key %q not_before", fe.KeyID), err: derr}
		}
		na, derr := parseOptTime(fe.NotAfter)
		if derr != nil {
			return nil, &usageError{msg: fmt.Sprintf("verify: keyring key %q not_after", fe.KeyID), err: derr}
		}
		enabled := true
		if fe.Enabled != nil {
			enabled = *fe.Enabled
		}
		entry := license.KeyEntry{
			KeyID:     fe.KeyID,
			Enabled:   enabled,
			Revoked:   fe.Revoked,
			NotBefore: nb,
			NotAfter:  na,
		}
		if err := ring.AddEncodedKey(entry, normalizePublicKey(fe.PublicKey)); err != nil {
			return nil, fmt.Errorf("verify: keyring key %q: %w", fe.KeyID, err)
		}
	}
	return ring, nil
}

// verifyRevocationKeyRing builds the key ring used to authenticate a revocation
// list. When -revocation-keyring is set it is loaded independently (revocation
// lists may be signed by a different key than licenses); otherwise the license
// verification ring is reused so the prior single-key behavior is preserved.
func verifyRevocationKeyRing(licenseRing *license.KeyRing, revocationKeyringPath string) (*license.KeyRing, error) {
	if revocationKeyringPath == "" {
		return licenseRing, nil
	}
	return loadKeyringFile(revocationKeyringPath)
}
