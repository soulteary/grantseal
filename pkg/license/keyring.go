package license

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"sort"
	"sync"
	"time"
)

// KeyEntry describes a trusted key ID and its lifecycle.
// Set PublicKey for [KeyRing.Add], which accepts Ed25519 keys.
// Leave it empty when passing a separate key to [KeyRing.AddEncodedKey]
// or [KeyRing.AddVerificationKey].
type KeyEntry struct {
	KeyID     string
	PublicKey ed25519.PublicKey
	Enabled   bool
	Revoked   bool
	NotBefore *time.Time
	NotAfter  *time.Time
}

// KeyRing holds trusted public keys for both protocols and is safe for
// concurrent use. Rotate to a distinct key ID to keep earlier signatures
// verifiable. Replacing the key at an existing ID discards the previous key.
type KeyRing struct {
	mu   sync.RWMutex
	keys map[string]KeyEntry
	pq   map[string]verificationKey
}

// NewKeyRing returns an empty ring.
func NewKeyRing() *KeyRing {
	return &KeyRing{keys: make(map[string]KeyEntry)}
}

// cloneKeyEntry returns a deep copy of e so callers can never share mutable
// state with the ring's internal map: the PublicKey byte slice is copied and
// the NotBefore/NotAfter pointers (when set) point at freshly allocated
// time.Time values. This is used both when storing into the ring (so a later
// mutation of the caller's input cannot alter stored keys) and when returning
// entries (so a caller mutating the returned entry cannot corrupt the ring).
func cloneKeyEntry(e KeyEntry) KeyEntry {
	out := e
	if e.PublicKey != nil {
		cp := make(ed25519.PublicKey, len(e.PublicKey))
		copy(cp, e.PublicKey)
		out.PublicKey = cp
	}
	if e.NotBefore != nil {
		nb := *e.NotBefore
		out.NotBefore = &nb
	}
	if e.NotAfter != nil {
		na := *e.NotAfter
		out.NotAfter = &na
	}
	return out
}

// Add inserts or replaces an Ed25519 key entry and validates the key length.
func (r *KeyRing) Add(e KeyEntry) error {
	if e.KeyID == "" {
		return newError(CodeMalformed, "empty key_id", nil)
	}
	if len(e.PublicKey) != ed25519.PublicKeySize {
		return newError(CodeMalformed, "invalid ed25519 public key size", nil)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.pq[e.KeyID]; ok {
		return keyConflict()
	}
	for _, key := range r.pq {
		if key.algorithm == AlgorithmHybrid && bytes.HasSuffix(key.public.Bytes(), e.PublicKey) {
			return keyConflict()
		}
	}
	if r.keys == nil {
		r.keys = make(map[string]KeyEntry)
	}
	// Store a deep copy so a later mutation of the caller's input (key bytes or
	// NotBefore/NotAfter pointers) cannot alter the stored entry.
	r.keys[e.KeyID] = cloneKeyEntry(e)
	return nil
}

// AddPublicKey is a convenience helper adding an enabled, non-revoked key.
func (r *KeyRing) AddPublicKey(keyID string, pub ed25519.PublicKey) error {
	return r.Add(KeyEntry{KeyID: keyID, PublicKey: pub, Enabled: true})
}

// AddPublicKeyBase64 imports a legacy Ed25519 key using base64.URLEncoding.
// Use [KeyRing.AddEncodedKey] for tagged protocol v3 keys.
func (r *KeyRing) AddPublicKeyBase64(keyID, encoded string) error {
	b, err := base64.URLEncoding.DecodeString(encoded)
	if err != nil {
		return newError(CodeMalformed, "invalid base64 public key", err)
	}
	return r.AddPublicKey(keyID, ed25519.PublicKey(b))
}

// LookupPublicKey resolves a legacy Ed25519 key_id to its entry, honoring only the immediate
// kill switches (unknown / revoked / disabled) and NOT the time window. It is
// the first half of issuance-window verification: the caller verifies the
// signature with entry.PublicKey, then calls CheckKeyPolicy with the signed
// Payload.IssuedAt to decide whether the key was valid AT ISSUANCE. This lets a
// key that has since passed its NotAfter still verify licenses it legitimately
// signed while it was active, while Revoked remains an immediate kill switch
// that rejects everything regardless of issuance time.
func (r *KeyRing) LookupPublicKey(keyID string) (KeyEntry, error) {
	r.mu.RLock()
	e, ok := r.keys[keyID]
	r.mu.RUnlock()
	if !ok {
		return KeyEntry{}, newError(CodeKeyUnknown, "unknown key_id", nil)
	}
	if e.Revoked {
		return KeyEntry{}, newError(CodeKeyRevoked, "key revoked", nil)
	}
	if !e.Enabled {
		return KeyEntry{}, newError(CodeKeyDisabled, "key disabled", nil)
	}
	// Return a deep copy so a caller mutating the entry (PublicKey bytes or
	// NotBefore/NotAfter) cannot corrupt the ring's internal state.
	return cloneKeyEntry(e), nil
}

// CheckKeyPolicy reports whether the key was within its issuance window at the
// given instant (typically the signed Payload.IssuedAt). Revoked/disabled keys
// are already excluded by LookupPublicKey; this enforces the NotBefore/NotAfter
// window. A zero issuedAt is treated as failing closed when a window is set.
func (r *KeyRing) CheckKeyPolicy(e KeyEntry, issuedAt time.Time) error {
	if e.Revoked {
		return newError(CodeKeyRevoked, "key revoked", nil)
	}
	if !e.Enabled {
		return newError(CodeKeyDisabled, "key disabled", nil)
	}
	if issuedAt.IsZero() && (e.NotBefore != nil || e.NotAfter != nil) {
		return newError(CodeKeyDisabled, "key window requires issuance time", nil)
	}
	if e.NotBefore != nil && issuedAt.Before(*e.NotBefore) {
		return newError(CodeKeyDisabled, "key was not yet active at issuance", nil)
	}
	if e.NotAfter != nil && issuedAt.After(*e.NotAfter) {
		return newError(CodeKeyDisabled, "key was past its validity window at issuance", nil)
	}
	return nil
}

// Lookup resolves an Ed25519 key and checks its enabled status, revocation
// and validity window at the supplied verification time.
//
// Deprecated: Use [KeyRing.LookupPublicKey] and [KeyRing.CheckKeyPolicy]
// for issuance-time checks. Legacy Ed25519 revocation lists still resolve
// keys at verification time.
func (r *KeyRing) Lookup(keyID string, now time.Time) (KeyEntry, error) {
	e, err := r.LookupPublicKey(keyID)
	if err != nil {
		return KeyEntry{}, err
	}
	if e.NotBefore != nil && now.Before(*e.NotBefore) {
		return KeyEntry{}, newError(CodeKeyDisabled, "key not yet active", nil)
	}
	if e.NotAfter != nil && now.After(*e.NotAfter) {
		return KeyEntry{}, newError(CodeKeyDisabled, "key past validity window", nil)
	}
	return e, nil
}

// KeyIDs returns the sorted list of key_ids in the ring (for diagnostics).
func (r *KeyRing) KeyIDs() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.keys)+len(r.pq))
	for k := range r.pq {
		out = append(out, k)
	}
	for k := range r.keys {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
