// Package suite adapts the standard library's signature primitives to the
// fixed set of wire algorithms. Policy and document framing live in pkg/license.
package suite

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
	"errors"
)

const (
	Ed25519 = "Ed25519"
	MLDSA44 = "ML-DSA-44"
	MLDSA65 = "ML-DSA-65"
	MLDSA87 = "ML-DSA-87"
	Hybrid  = "MLDSA65-Ed25519-SHA512"
)

var (
	errAlgorithm = errors.New("unknown signature algorithm")
	errKey       = errors.New("invalid key for signature algorithm")
	errSignature = errors.New("invalid signature")
)

func parameters(algorithm string) (mldsa.Parameters, bool) {
	switch algorithm {
	case Ed25519:
		return mldsa.Parameters{}, true
	case MLDSA44:
		return mldsa.MLDSA44(), true
	case MLDSA65, Hybrid:
		return mldsa.MLDSA65(), true
	case MLDSA87:
		return mldsa.MLDSA87(), true
	default:
		return mldsa.Parameters{}, false
	}
}

// Sizes returns the lengths of the raw public key, private seed(s) and
// signature. Algorithm names are exact and never inferred from lengths.
func Sizes(algorithm string) (public, private, signature int, ok bool) {
	p, ok := parameters(algorithm)
	if !ok {
		return 0, 0, 0, false
	}
	if algorithm != Ed25519 {
		public, private, signature = p.PublicKeySize(), mldsa.PrivateKeySize, p.SignatureSize()
	}
	if algorithm == Ed25519 || algorithm == Hybrid {
		public += ed25519.PublicKeySize
		private += ed25519.SeedSize
		signature += ed25519.SignatureSize
	}
	return public, private, signature, true
}

// RFC 10073 sections 2, 3 and 6, OID 1.3.6.1.5.5.7.6.48. The application
// context is empty. The ML-DSA component still takes this specific label
// as its own context. The Ed25519 component is pure Ed25519.
const compositeLabel = "COMPSIG-MLDSA65-Ed25519-SHA512"

func compositeMessage(message []byte) []byte {
	const header = "CompositeAlgorithmSignatures2025" + compositeLabel + "\x00"
	digest := sha512.Sum512(message)
	return append([]byte(header), digest[:]...)
}
