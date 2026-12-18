package issuer

import (
	"crypto/ed25519"
	"fmt"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

// Signer handles legacy Ed25519 signing. DocumentSigner supports all suites.
type Signer struct {
	keyID string
	priv  ed25519.PrivateKey
}

func (Signer) String() string     { return "[redacted signer]" }
func (s Signer) GoString() string { return s.String() }

// NewSigner constructs a Signer from a key_id and private key.
func NewSigner(keyID string, priv ed25519.PrivateKey) (*Signer, error) {
	if keyID == "" {
		return nil, fmt.Errorf("issuer: signer key_id empty")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("issuer: invalid private key size")
	}
	return &Signer{keyID: keyID, priv: priv}, nil
}

// SignPayload sets the key ID in place and fills the schema version if zero.
// It validates and signs the canonical payload for a v2 Ed25519 envelope.
func (s *Signer) SignPayload(p *license.Payload) (*license.Envelope, error) {
	if s == nil {
		return nil, fmt.Errorf("issuer: nil signer")
	}
	if p == nil {
		return nil, fmt.Errorf("issuer: nil payload")
	}
	p.KeyID = s.keyID
	if p.SchemaVersion == 0 {
		p.SchemaVersion = license.LicenseSchemaVersion
	}
	if err := ValidateForIssue(p); err != nil {
		return nil, fmt.Errorf("issuer: invalid license: %w", err)
	}
	canonical, err := license.CanonicalBytes(p)
	if err != nil {
		return nil, fmt.Errorf("issuer: canonicalize: %w", err)
	}
	sig := ed25519.Sign(s.priv, license.LicenseSigningInput(canonical))
	return license.NewEnvelope(license.AlgorithmEd25519, s.keyID, canonical, sig), nil
}

// SignCanonical signs bare bytes only for legacy schema 1 revocations.
// V2 and v3 revocations have separate signing domains.
func (s *Signer) SignCanonical(canonical []byte) []byte {
	return ed25519.Sign(s.priv, canonical)
}

// SignLicenseBytes signs caller-provided license payload bytes using the
// v2 license signing domain, matching what the client verifier checks. It exists
// for advanced issuers and tests that need to sign bytes that are not
// necessarily canonical (e.g. to exercise the client's canonical-equality
// rejection). Normal issuance should use SignPayload.
func SignLicenseBytes(s *Signer, payloadBytes []byte) []byte {
	return ed25519.Sign(s.priv, license.LicenseSigningInput(payloadBytes))
}

// SignRevocationBytes signs caller-provided revocation payload bytes using the
// revocation v2 signing domain. Used by BuildRevocationListV2 and tests.
func SignRevocationBytes(s *Signer, payloadBytes []byte) []byte {
	return ed25519.Sign(s.priv, license.RevocationSigningInput(payloadBytes))
}

// KeyID returns the signer's key id, or "" for a nil signer.
func (s *Signer) KeyID() string {
	if s == nil {
		return ""
	}
	return s.keyID
}
