package license

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"strings"

	"github.com/soulteary/grantseal/v2/internal/suite"
)

const publicPrefix = "grantseal-public-v3:"

// verificationKey stores only parsed public data. Reusing the existing
// KeyEntry for lifecycle fields preserves unkeyed literals in older clients.
type verificationKey struct {
	lifecycle KeyEntry
	algorithm Algorithm
	public    *suite.PublicKey
}

// EncodePublicKey returns a typed v3 key or the original untagged Ed25519
// format. It returns an empty string for unknown suites or invalid lengths.
func EncodePublicKey(alg Algorithm, raw []byte) string {
	size, _, _, ok := suite.Sizes(string(alg))
	if !ok || len(raw) != size {
		return ""
	}
	encoded := base64.URLEncoding.EncodeToString(raw)
	if alg == AlgorithmEd25519 {
		return encoded
	}
	return publicPrefix + string(alg) + ":" + encoded
}

// AddEncodedKey imports an issuer's public key. The KeyEntry supplies the
// trusted ID and lifecycle only. No signature document can add or replace keys.
func (r *KeyRing) AddEncodedKey(e KeyEntry, encoded string) error {
	if len(e.PublicKey) > 0 || len(encoded) > 8192 {
		return newError(CodeMalformed, "invalid verification key input", nil)
	}
	encoded = strings.TrimSuffix(strings.TrimSuffix(encoded, "\n"), "\r")
	alg := AlgorithmEd25519
	if tag, ok := strings.CutPrefix(encoded, publicPrefix); ok {
		name, body, found := strings.Cut(tag, ":")
		alg = Algorithm(name)
		if !found || !alg.isV3() {
			return newError(CodeUnsupportedAlgorithm, "unknown public key suite", nil)
		}
		encoded = body
	}
	raw, err := base64.URLEncoding.Strict().DecodeString(encoded)
	if err != nil || base64.URLEncoding.EncodeToString(raw) != encoded {
		return newError(CodeMalformed, "invalid public key encoding", nil)
	}
	return r.AddVerificationKey(e, alg, raw)
}

// AddVerificationKey binds a raw public key to an explicit algorithm.
// Replacements must use the same suite. For a hybrid key, update the
// lifecycle of the identical pair or replace both components together.
// Use a distinct ID to keep the previous key available during rotation.
func (r *KeyRing) AddVerificationKey(e KeyEntry, alg Algorithm, raw []byte) error {
	if r == nil || len(e.PublicKey) > 0 || (e.NotBefore != nil && e.NotAfter != nil && e.NotAfter.Before(*e.NotBefore)) {
		return newError(CodeMalformed, "invalid key metadata", nil)
	}
	if alg == AlgorithmEd25519 {
		e.PublicKey = ed25519.PublicKey(raw)
		return r.Add(e)
	}
	if !alg.isV3() {
		return newError(CodeUnsupportedAlgorithm, "unknown verification key suite", nil)
	}
	if !ValidV3KeyID(e.KeyID) {
		return newError(CodeMalformed, "invalid v3 key ID", nil)
	}
	pk, err := suite.ParsePublic(string(alg), raw)
	if err != nil {
		return newError(CodeMalformed, "unusable public key", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.keys[e.KeyID]; ok {
		return keyConflict()
	}
	if prev, ok := r.pq[e.KeyID]; ok && prev.algorithm != alg {
		return keyConflict()
	}
	if alg == AlgorithmHybrid {
		for _, ed := range r.keys {
			if bytes.HasSuffix(raw, ed.PublicKey) {
				return keyConflict()
			}
		}
	}
	for id, old := range r.pq {
		if old.algorithm == AlgorithmHybrid && alg == AlgorithmMLDSA65 && bytes.HasPrefix(old.public.Bytes(), raw) {
			return keyConflict()
		}
		if alg == AlgorithmHybrid && old.algorithm == AlgorithmMLDSA65 && bytes.HasPrefix(raw, old.public.Bytes()) {
			return keyConflict()
		}
		if alg == AlgorithmHybrid && old.algorithm == AlgorithmHybrid {
			other := old.public.Bytes()
			// Changing lifecycle metadata is safe for the identical pair.
			// Key rotation must replace both components, even for the same ID.
			if id == e.KeyID && bytes.Equal(raw, other) {
				continue
			}
			n := len(raw) - ed25519.PublicKeySize
			if bytes.Equal(raw[:n], other[:n]) || bytes.Equal(raw[n:], other[n:]) {
				return keyConflict()
			}
		}
	}
	if r.pq == nil {
		r.pq = make(map[string]verificationKey)
	}
	r.pq[e.KeyID] = verificationKey{cloneKeyEntry(e), alg, pk}
	return nil
}

func keyConflict() error {
	return newError(CodeMalformed, "key ID or composite component reused across suites", nil)
}

func (r *KeyRing) lookupV3(id string, algorithm Algorithm) (verificationKey, error) {
	r.mu.RLock()
	key, ok := r.pq[id]
	r.mu.RUnlock()
	switch {
	case !ok:
		return verificationKey{}, newError(CodeKeyUnknown, "unknown v3 key ID", nil)
	case key.algorithm != algorithm:
		return verificationKey{}, newError(CodeUnsupportedAlgorithm, "key suite mismatch", nil)
	case key.lifecycle.Revoked:
		return verificationKey{}, newError(CodeKeyRevoked, "key revoked", nil)
	case !key.lifecycle.Enabled:
		return verificationKey{}, newError(CodeKeyDisabled, "key disabled", nil)
	}
	return key, nil
}
