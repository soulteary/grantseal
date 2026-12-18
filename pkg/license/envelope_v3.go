package license

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/soulteary/grantseal/v2/internal/suite"
)

const (
	ProtocolV3        = 3
	PurposeLicense    = "license"
	PurposeRevocation = "revocation"
)

// Metadata is routing information. Treat it as untrusted until the exact
// document has been verified under the client's policy.
type Metadata struct {
	ProtocolVersion int       `json:"protocol_version"`
	Algorithm       Algorithm `json:"algorithm"`
	KeyID           string    `json:"key_id"`
	Purpose         string    `json:"purpose"`
}

// EnvelopeV3 frames an existing canonical claims document. Signatures has
// exactly one entry, including for the single RFC 10073 composite signature.
type EnvelopeV3 struct {
	Metadata
	Payload    string   `json:"payload"`
	Signatures []string `json:"signatures"`
}

// ValidV3KeyID limits identifiers to portable ASCII tokens.
func ValidV3KeyID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i, b := range []byte(id) {
		if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' {
			continue
		}
		if i == 0 || b != '-' && b != '_' && b != '.' {
			return false
		}
	}
	return true
}

// NewV3Envelope permits a nil signature while preparing SigningInput.
// Marshaling for distribution requires an exact-size signature.
func NewV3Envelope(alg Algorithm, keyID, purpose string, canonical, signature []byte) *EnvelopeV3 {
	return &EnvelopeV3{Metadata: Metadata{ProtocolV3, alg, keyID, purpose}, Payload: b64.EncodeToString(canonical), Signatures: []string{b64.EncodeToString(signature)}}
}

func documentCap(purpose string) int {
	if purpose == PurposeRevocation {
		return MaxRevocationFileSize
	}
	return MaxLicenseFileSize
}

func (e *EnvelopeV3) checkHeader(purpose string) error {
	if e == nil || purpose != PurposeLicense && purpose != PurposeRevocation || e.Purpose != purpose || !ValidV3KeyID(e.KeyID) {
		return newError(CodeMalformed, "invalid v3 document header or purpose", nil)
	}
	if e.ProtocolVersion != ProtocolV3 {
		return newError(CodeUnsupportedSchema, "unsupported envelope protocol", nil)
	}
	if !e.Algorithm.isV3() {
		return newError(CodeUnsupportedAlgorithm, "unsupported v3 signature suite", nil)
	}
	return nil
}

func decodeV3(encoded string, limit int) ([]byte, error) {
	if len(encoded) == 0 || len(encoded) > limit || strings.ContainsAny(encoded, "\r\n") {
		return nil, newError(CodeMalformed, "invalid v3 Base64URL field", nil)
	}
	raw, err := base64.URLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, newError(CodeMalformed, "invalid padded Base64URL", err)
	}
	return raw, nil
}

func (e *EnvelopeV3) signature() ([]byte, error) {
	_, _, size, _ := suite.Sizes(string(e.Algorithm))
	if len(e.Signatures) != 1 || len(e.Signatures[0]) != b64.EncodedLen(size) {
		return nil, newError(CodeSignatureInvalid, "expected one complete signature", nil)
	}
	sig, err := decodeV3(e.Signatures[0], b64.EncodedLen(size))
	if err != nil {
		return nil, err
	}
	if len(sig) != size {
		return nil, newError(CodeSignatureInvalid, "unexpected signature length", nil)
	}
	return sig, nil
}

// SigningInput constructs the bytes to sign from the purpose, protocol,
// exact suite, key ID and decoded payload. It does not verify a signature
// or check that the supplied payload is canonical.
func (e *EnvelopeV3) SigningInput() ([]byte, error) {
	if e == nil {
		return nil, newError(CodeMalformed, "nil v3 document", nil)
	}
	if err := e.checkHeader(e.Purpose); err != nil {
		return nil, err
	}
	raw, err := decodeV3(e.Payload, documentCap(e.Purpose))
	if err != nil {
		return nil, err
	}
	return e.signingInput(raw), nil
}

func (e *EnvelopeV3) signingInput(raw []byte) []byte {
	prefix := "grantseal/" + e.Purpose + "/v3\x00" + string(e.Algorithm) + "\x00" + e.KeyID + "\x00"
	return append([]byte(prefix), raw...)
}

// MarshalJSONIndent checks both raw field sizes and the complete wire limit.
func (e *EnvelopeV3) MarshalJSONIndent() ([]byte, error) {
	if e == nil {
		return nil, newError(CodeMalformed, "nil v3 document", nil)
	}
	if len(e.Payload) > documentCap(e.Purpose) {
		return nil, newError(CodeFileTooLarge, "payload exceeds document limit", nil)
	}
	if err := e.checkHeader(e.Purpose); err != nil {
		return nil, err
	}
	if _, err := decodeV3(e.Payload, documentCap(e.Purpose)); err != nil {
		return nil, err
	}
	if _, err := e.signature(); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return nil, newError(CodeMalformed, "encode v3 envelope", err)
	}
	if len(data) > documentCap(e.Purpose) {
		return nil, newError(CodeFileTooLarge, "v3 document exceeds limit", nil)
	}
	return data, nil
}

// parseDocument routes by the explicit outer version. Only a missing
// protocol_version can denote a legacy envelope. Never reinterpret a v3
// parse or verification failure as a request for the older grammar.
func parseDocument(data []byte, purpose string) (*EnvelopeV3, error) {
	if len(data) > documentCap(purpose) {
		return nil, newError(CodeFileTooLarge, "document exceeds limit", nil)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, newError(CodeMalformed, "invalid document", err)
	}
	if _, ok := fields["protocol_version"]; !ok {
		return nil, nil
	}
	if !utf8.Valid(data) || len(fields) != 6 {
		return nil, newError(CodeMalformed, "invalid v3 envelope fields", nil)
	}
	for _, key := range []string{"algorithm", "key_id", "purpose", "payload", "signatures"} {
		if _, ok := fields[key]; !ok {
			return nil, newError(CodeMalformed, "missing v3 field", nil)
		}
	}
	// Bound the array before allocating a slice of potentially many entries.
	if len(fields["signatures"]) > 8192 {
		return nil, newError(CodeFileTooLarge, "signature array exceeds limit", nil)
	}
	var e EnvelopeV3
	if err := decodeStrictJSON(data, &e, documentCap(purpose)); err != nil {
		return nil, err
	}
	if err := e.checkHeader(purpose); err != nil {
		return nil, err
	}
	return &e, nil
}

// DocumentInfo reads license routing metadata without authenticating it.
func DocumentInfo(data []byte) (Metadata, error) {
	e, err := parseDocument(data, PurposeLicense)
	if err != nil {
		return Metadata{}, err
	}
	if e != nil {
		return e.Metadata, nil
	}
	legacy, err := ParseEnvelope(data)
	if err != nil {
		return Metadata{}, err
	}
	return Metadata{2, legacy.Algorithm, legacy.KeyID, PurposeLicense}, nil
}

func (e *EnvelopeV3) authenticate(ring *KeyRing, now time.Time, policy SignaturePolicy) ([]byte, KeyEntry, error) {
	if err := policy.check(e.Algorithm, now); err != nil {
		return nil, KeyEntry{}, err
	}
	key, err := ring.lookupV3(e.KeyID, e.Algorithm)
	if err != nil {
		return nil, KeyEntry{}, err
	}
	sig, err := e.signature()
	if err != nil {
		return nil, KeyEntry{}, err
	}
	raw, err := decodeV3(e.Payload, documentCap(e.Purpose))
	if err != nil {
		return nil, KeyEntry{}, err
	}
	if err := key.public.Verify(e.signingInput(raw), sig); err != nil {
		return nil, KeyEntry{}, newError(CodeSignatureInvalid, "invalid document signature", err)
	}
	return raw, key.lifecycle, nil
}

// V3SigningInput frames raw canonical bytes before Base64URL encoding.
func V3SigningInput(alg Algorithm, id, purpose string, raw []byte) ([]byte, error) {
	e := EnvelopeV3{Metadata: Metadata{ProtocolV3, alg, id, purpose}}
	if err := e.checkHeader(purpose); err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, newError(CodeMalformed, "empty claims", nil)
	}
	if b64.EncodedLen(len(raw)) > documentCap(purpose) {
		return nil, newError(CodeFileTooLarge, "payload exceeds cap", nil)
	}
	return e.signingInput(raw), nil
}
