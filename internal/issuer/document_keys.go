package issuer

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"strings"

	"github.com/soulteary/grantseal/v2/internal/suite"
	"github.com/soulteary/grantseal/v2/pkg/license"
)

// DocumentSigner holds exactly one suite and one key ID. The key file is
// checked against the caller's choice, never used to select an algorithm.
type DocumentSigner struct {
	keyID     string
	algorithm license.Algorithm
	legacy    *Signer
	pq        *suite.PrivateKey
}

// Format metadata explicitly so diagnostic output never formats key internals.
func (DocumentSigner) String() string     { return "[redacted document signer]" }
func (s DocumentSigner) GoString() string { return s.String() }

func (s *DocumentSigner) KeyID() string {
	if s == nil {
		return ""
	}
	return s.keyID
}

func (s *DocumentSigner) Algorithm() license.Algorithm {
	if s == nil {
		return ""
	}
	return s.algorithm
}

// PublicKey returns the verification key in its distribution format.
func (s *DocumentSigner) PublicKey() string {
	if s == nil || (s.legacy == nil && s.pq == nil) {
		return ""
	}
	if s.legacy != nil {
		return license.EncodePublicKey(s.algorithm, s.legacy.priv.Public().(ed25519.PublicKey))
	}
	return license.EncodePublicKey(s.algorithm, s.pq.Public().Bytes())
}

func checkV3Key(alg license.Algorithm, id string) error {
	if _, _, _, ok := suite.Sizes(string(alg)); !ok || alg == license.AlgorithmEd25519 {
		return license.ErrUnsupportedAlgorithm
	}
	if !license.ValidV3KeyID(id) {
		return fmt.Errorf("issuer: invalid v3 key_id: %w", license.ErrMalformed)
	}
	return nil
}

const privatePrefix = "grantseal-private-v3:"

// GenerateKeyFiles creates a key pair for the requested suite. A v3 file
// has one suite tag, including for hybrid keys with two independent seeds.
func GenerateKeyFiles(alg license.Algorithm, keyID, dir string, force bool) (string, string, error) {
	if alg == license.AlgorithmEd25519 {
		kp, err := GenerateKeyPair(keyID)
		if err != nil {
			return "", "", err
		}
		return kp.WriteKeyFiles(dir, force)
	}
	if err := checkV3Key(alg, keyID); err != nil {
		return "", "", err
	}
	priv, err := suite.Generate(string(alg))
	if err != nil {
		return "", "", fmt.Errorf("issuer: generate key: %w", err)
	}
	private := privatePrefix + string(alg) + ":" + base64.URLEncoding.EncodeToString(priv.Bytes())
	public := license.EncodePublicKey(alg, priv.Public().Bytes())
	verify := func(privPath, pubPath string) error {
		s, err := LoadDocumentSigner(alg, keyID, privPath)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(pubPath)
		if err != nil {
			return err
		}
		if string(data) != s.PublicKey()+"\n" {
			return fmt.Errorf("staged public key does not match staged private key")
		}
		return nil
	}
	return writeKeyFiles(dir, keyID, force, private, public, verify)
}

// NewDocumentSigner imports one raw 32-byte seed or, for the hybrid suite,
// the ML-DSA-65 seed followed by the independent Ed25519 seed. For key files
// use LoadDocumentSigner to check the format against the requested suite.
func NewDocumentSigner(alg license.Algorithm, keyID string, seed []byte) (*DocumentSigner, error) {
	if alg == license.AlgorithmEd25519 {
		if len(seed) != ed25519.SeedSize {
			return nil, license.ErrMalformed
		}
		return legacyDocumentSigner(keyID, ed25519.NewKeyFromSeed(seed))
	}
	if err := checkV3Key(alg, keyID); err != nil {
		return nil, err
	}
	key, err := suite.ParsePrivate(string(alg), seed)
	if err != nil {
		return nil, fmt.Errorf("issuer: invalid private key: %w", err)
	}
	return &DocumentSigner{keyID: keyID, algorithm: alg, pq: key}, nil
}

func legacyDocumentSigner(keyID string, priv ed25519.PrivateKey) (*DocumentSigner, error) {
	legacy, err := NewSigner(keyID, priv)
	if err != nil {
		return nil, err
	}
	return &DocumentSigner{keyID: keyID, algorithm: license.AlgorithmEd25519, legacy: legacy}, nil
}

// LoadDocumentSigner retains the old Ed25519 format and requires canonical,
// single-line padded Base64URL with a matching explicit algorithm for v3.
func LoadDocumentSigner(alg license.Algorithm, keyID, path string) (*DocumentSigner, error) {
	if alg == license.AlgorithmEd25519 {
		priv, err := LoadPrivateKey(path)
		if err != nil {
			return nil, err
		}
		return legacyDocumentSigner(keyID, priv)
	}
	if err := checkV3Key(alg, keyID); err != nil {
		return nil, err
	}
	data, err := readPrivateKeyFile(path)
	if err != nil {
		return nil, err
	}
	line := strings.TrimSuffix(string(data), "\n")
	if len(line) < len(data) {
		line = strings.TrimSuffix(line, "\r")
	}
	b64, ok := strings.CutPrefix(line, privatePrefix+string(alg)+":")
	if !ok {
		return nil, fmt.Errorf("issuer: private key type mismatch: %w", license.ErrUnsupportedAlgorithm)
	}
	_, n, _, _ := suite.Sizes(string(alg))
	seed, err := base64.URLEncoding.Strict().DecodeString(b64)
	if err != nil || len(seed) != n || strings.ContainsAny(b64, "\r\n") {
		return nil, fmt.Errorf("issuer: invalid private key encoding: %w", license.ErrMalformed)
	}
	return NewDocumentSigner(alg, keyID, seed)
}
