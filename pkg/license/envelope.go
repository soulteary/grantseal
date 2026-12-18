package license

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
)

// Envelope is a protocol v2 license. Payload carries the Base64URL-encoded
// canonical claims. Signature carries the Base64URL-encoded Ed25519 signature
// over [LicenseSigningInput], including its domain prefix. For protocol v3
// see [EnvelopeV3].
type Envelope struct {
	Algorithm Algorithm `json:"algorithm"`
	KeyID     string    `json:"key_id"`
	Payload   string    `json:"payload"`   // Base64URL(canonical payload)
	Signature string    `json:"signature"` // Base64URL(ed25519 signature)
}

var b64 = base64.URLEncoding

// NewEnvelope builds an envelope from canonical payload bytes and a raw
// signature. It does not itself perform signing (that lives in internal/issuer).
func NewEnvelope(alg Algorithm, keyID string, canonical, signature []byte) *Envelope {
	return &Envelope{
		Algorithm: alg,
		KeyID:     keyID,
		Payload:   b64.EncodeToString(canonical),
		Signature: b64.EncodeToString(signature),
	}
}

// MarshalJSONIndent returns the envelope as pretty-printed JSON for files.
func (e *Envelope) MarshalJSONIndent() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(e); err != nil {
		return nil, newError(CodeMalformed, "marshal envelope", err)
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// ParseEnvelope decodes a bounded protocol v2 license without verifying it.
// Use [Verifier.VerifyDocument] to authenticate either supported protocol
// under an explicit policy or [Manager.Validate] for authorization.
func ParseEnvelope(data []byte) (*Envelope, error) {
	if len(data) == 0 {
		return nil, newError(CodeMalformed, "empty license data", nil)
	}
	if len(data) > MaxLicenseFileSize {
		return nil, newError(CodeFileTooLarge, "license data exceeds size cap", nil)
	}
	var env Envelope
	if err := decodeStrictJSON(data, &env, MaxLicenseFileSize); err != nil {
		return nil, err
	}
	if env.Algorithm == "" || env.KeyID == "" || env.Payload == "" || env.Signature == "" {
		return nil, newError(CodeMalformed, "envelope missing required fields", nil)
	}
	return &env, nil
}

// DecodeCanonical decodes the Base64URL payload without checking that it
// is canonical JSON. [Verifier.Verify] checks canonical equality.
func (e *Envelope) DecodeCanonical() ([]byte, error) {
	b, err := b64.DecodeString(e.Payload)
	if err != nil {
		return nil, newError(CodeMalformed, "invalid base64 payload", err)
	}
	if len(b) == 0 {
		return nil, newError(CodeMalformed, "empty payload", nil)
	}
	return b, nil
}

// DecodeSignature decodes the Base64URL field. [Verifier.Verify] checks
// the Ed25519 signature length and verifies the signature.
func (e *Envelope) DecodeSignature() ([]byte, error) {
	b, err := b64.DecodeString(e.Signature)
	if err != nil {
		return nil, newError(CodeMalformed, "invalid base64 signature", err)
	}
	return b, nil
}

// DecodePayload decodes untrusted claims without checking the signature
// or canonical equality.
func (e *Envelope) DecodePayload() (*Payload, error) {
	raw, err := e.DecodeCanonical()
	if err != nil {
		return nil, err
	}
	return decodePayload(raw)
}

// decodePayload consumes the same canonical bytes already read by Verify.
// DecodePayload also uses this path when called independently.
func decodePayload(raw []byte) (*Payload, error) {
	var p Payload
	// The canonical payload is bounded by the license file size cap; reuse it
	// here so an over-large embedded payload is rejected before struct decode.
	if err := decodeStrictJSON(raw, &p, MaxLicenseFileSize); err != nil {
		return nil, err
	}
	return &p, nil
}
