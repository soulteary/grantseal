package suite

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/subtle"
)

// PrivateKey is an issuer-only key. Its zero value cannot sign.
type PrivateKey struct {
	algorithm string
	ml        *mldsa.PrivateKey
	ed        ed25519.PrivateKey
}

// Keep diagnostic formatting from exposing private key bytes.
func (PrivateKey) String() string       { return "[redacted private key]" }
func (key PrivateKey) GoString() string { return key.String() }

// Generate generates each component independently, including fresh traditional
// keys for composites. Do not reuse components in any other key.
func Generate(algorithm string) (*PrivateKey, error) {
	params, ok := parameters(algorithm)
	if !ok {
		return nil, errAlgorithm
	}
	key := &PrivateKey{algorithm: algorithm}
	if algorithm != Ed25519 {
		ml, err := mldsa.GenerateKey(params)
		if err != nil {
			return nil, err
		}
		key.ml = ml
	}
	if algorithm == Ed25519 || algorithm == Hybrid {
		_, ed, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		key.ed = ed
	}
	return key, nil
}

// ParsePrivate imports seed encodings, never expanded keys. The caller must
// authenticate the suite identifier and ensure independent key provenance.
func ParsePrivate(algorithm string, raw []byte) (*PrivateKey, error) {
	_, size, _, ok := Sizes(algorithm)
	if !ok {
		return nil, errAlgorithm
	}
	if len(raw) != size {
		return nil, errKey
	}
	if algorithm == Hybrid && subtle.ConstantTimeCompare(raw[:mldsa.PrivateKeySize], raw[mldsa.PrivateKeySize:]) == 1 {
		return nil, errKey
	}
	key := &PrivateKey{algorithm: algorithm}
	if algorithm != Ed25519 {
		params, _ := parameters(algorithm)
		ml, err := mldsa.NewPrivateKey(params, raw[:mldsa.PrivateKeySize])
		if err != nil {
			return nil, err
		}
		key.ml = ml
		raw = raw[mldsa.PrivateKeySize:]
	}
	if len(raw) != 0 {
		key.ed = ed25519.NewKeyFromSeed(raw)
	}
	return key, nil
}

// Bytes returns a fresh encoding of the private seed(s). Never log this value.
func (key *PrivateKey) Bytes() []byte {
	if key == nil {
		return nil
	}
	var out []byte
	if key.ml != nil {
		out = key.ml.Bytes()
	}
	if key.ed != nil {
		out = append(out, key.ed.Seed()...)
	}
	return out
}

// Public returns the corresponding verification key with no private material.
func (key *PrivateKey) Public() *PublicKey {
	if key == nil || key.algorithm == "" {
		return nil
	}
	pub := &PublicKey{algorithm: key.algorithm}
	if key.ml != nil {
		pub.ml = key.ml.PublicKey()
	}
	if key.ed != nil {
		pub.ed = key.ed.Public().(ed25519.PublicKey)
	}
	return pub
}

// Sign uses the standard library's randomized ML-DSA signing mode.
func (key *PrivateKey) Sign(message []byte) ([]byte, error) {
	if key == nil {
		return nil, errKey
	}
	switch key.algorithm {
	case Ed25519:
		return ed25519.Sign(key.ed, message), nil
	case MLDSA44, MLDSA65, MLDSA87:
		return key.ml.Sign(rand.Reader, message, nil)
	case Hybrid:
		rep := compositeMessage(message)
		ml, err := key.ml.Sign(rand.Reader, rep, &mldsa.Options{Context: compositeLabel})
		if err != nil {
			return nil, err
		}
		return append(ml, ed25519.Sign(key.ed, rep)...), nil
	default:
		return nil, errAlgorithm
	}
}
