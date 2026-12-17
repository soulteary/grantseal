package suite

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
)

// PublicKey is an immutable, parsed verification key.
type PublicKey struct {
	algorithm string
	ml        *mldsa.PublicKey
	ed        ed25519.PublicKey
}

// ParsePublic accepts only the exact encoding of the specified algorithm.
// RFC 10073 section 4 places the ML-DSA component first in every raw value.
func ParsePublic(algorithm string, raw []byte) (*PublicKey, error) {
	size, _, _, ok := Sizes(algorithm)
	if !ok {
		return nil, errAlgorithm
	}
	if len(raw) != size {
		return nil, errKey
	}
	key := &PublicKey{algorithm: algorithm}
	if algorithm != Ed25519 {
		params, _ := parameters(algorithm)
		n := params.PublicKeySize()
		ml, err := mldsa.NewPublicKey(params, raw[:n])
		if err != nil {
			return nil, err
		}
		key.ml = ml
		raw = raw[n:]
	}
	key.ed = bytes.Clone(raw)
	return key, nil
}

// Bytes returns a fresh encoding of the public key.
func (key *PublicKey) Bytes() []byte {
	if key == nil {
		return nil
	}
	var out []byte
	if key.ml != nil {
		out = key.ml.Bytes()
	}
	return append(out, key.ed...)
}

// Verify verifies exactly one suite. A composite signature must contain and
// authenticate both components. No component is retried as a standalone key.
func (key *PublicKey) Verify(message, signature []byte) error {
	if key == nil {
		return errKey
	}
	_, _, size, ok := Sizes(key.algorithm)
	if !ok || len(signature) != size {
		return errSignature
	}
	switch key.algorithm {
	case Hybrid:
		rep := compositeMessage(message)
		const split = mldsa.MLDSA65SignatureSize
		if mldsa.Verify(key.ml, rep, signature[:split], &mldsa.Options{Context: compositeLabel}) != nil ||
			!ed25519.Verify(key.ed, rep, signature[split:]) {
			return errSignature
		}
	case Ed25519:
		if !ed25519.Verify(key.ed, message, signature) {
			return errSignature
		}
	default:
		if mldsa.Verify(key.ml, message, signature, nil) != nil {
			return errSignature
		}
	}
	return nil
}
