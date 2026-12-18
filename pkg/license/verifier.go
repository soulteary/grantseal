package license

import (
	"crypto/ed25519"
	"crypto/subtle"
	"time"
)

// Verifier checks a license envelope against a KeyRing. It verifies that:
//   - Verify accepts only frozen v2, VerifyDocument uses a trusted suite policy,
//   - the key_id resolves to an enabled, non-revoked, in-window public key,
//   - the signature covers the exact canonical payload bytes,
//   - the payload's embedded key_id matches the envelope key_id.
//
// It performs no time/device/product policy checks — that is the validator's
// job. The verifier is fail-closed: it returns a stable error on every
// supported entry point instead of panicking (continuously fuzz/race verified
// in CI).
type Verifier struct {
	ring *KeyRing
}

// NewVerifier returns a Verifier bound to the given key ring.
func NewVerifier(ring *KeyRing) *Verifier {
	return &Verifier{ring: ring}
}

// VerifyResult holds the outcome of a successful cryptographic verification.
type VerifyResult struct {
	Payload   *Payload
	KeyID     string
	Canonical []byte
}

// Verify validates the envelope signature and returns the decoded payload on
// success. The signed IssuedAt selects the key window. The time argument is retained for compatibility.
func (v *Verifier) Verify(env *Envelope, now time.Time) (*VerifyResult, error) {
	if v == nil || v.ring == nil {
		return nil, newError(CodeSignatureInvalid, "verifier not configured", nil)
	}
	if env == nil {
		return nil, newError(CodeMalformed, "nil envelope", nil)
	}
	if !env.Algorithm.Valid() {
		return nil, newError(CodeUnsupportedAlgorithm, "unsupported algorithm "+string(env.Algorithm), nil)
	}

	// Issuance-window semantics: look up the key honoring only immediate kill
	// switches (unknown/revoked/disabled), verify the signature, then check the
	// key's validity window against the SIGNED Payload.IssuedAt (not wall-clock
	// now). This lets a since-expired key still verify licenses it legitimately
	// signed while active, while revoked keys reject everything.
	entry, err := v.ring.LookupPublicKey(env.KeyID)
	if err != nil {
		return nil, err
	}

	canonical, err := env.DecodeCanonical()
	if err != nil {
		return nil, err
	}
	sig, err := env.DecodeSignature()
	if err != nil {
		return nil, err
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, newError(CodeSignatureInvalid, "bad signature length", nil)
	}

	// ed25519.Verify is constant-time in the crypto sense and returns a bool.
	// The signature covers the license signing-domain prefix followed by the
	// canonical payload bytes (domain separation, see model.go).
	if !ed25519.Verify(entry.PublicKey, licenseSigningInput(canonical), sig) {
		return nil, newError(CodeSignatureInvalid, "signature does not match", nil)
	}

	return v.verifiedPayload(canonical, env.KeyID, entry, false)
}

// VerifyDocument authenticates a license, but does not grant access. Apply
// Manager.Validate for product, device, entitlement and freshness checks.
func (v *Verifier) VerifyDocument(data []byte, now time.Time, policy SignaturePolicy) (*VerifyResult, error) {
	if v == nil || v.ring == nil {
		return nil, newError(CodeSignatureInvalid, "verifier not configured", nil)
	}
	// Explicit legacy-only verification retains the original v2 parser and cost.
	if policy.Mode != LegacyOnly {
		e, err := parseDocument(data, PurposeLicense)
		if err != nil {
			return nil, err
		}
		if e != nil {
			raw, key, err := e.authenticate(v.ring, now, policy)
			if err != nil {
				return nil, err
			}
			return v.verifiedPayload(raw, e.KeyID, key, true)
		}
	}
	env, err := ParseEnvelope(data)
	if err != nil {
		return nil, err
	}
	if err := policy.check(env.Algorithm, now); err != nil {
		return nil, err
	}
	return v.Verify(env, now)
}

func (v *Verifier) verifiedPayload(canonical []byte, keyID string, entry KeyEntry, v3 bool) (*VerifyResult, error) {
	payload, err := decodePayload(canonical)
	if err != nil {
		return nil, err
	}
	if v3 && payload.SchemaVersion != LicenseSchemaVersion {
		return nil, newError(CodeUnsupportedSchema, "unsupported v3 claims schema", nil)
	}
	// The signed payload must reference the same key_id as the envelope,
	// preventing key_id substitution across a valid signature.
	if payload.KeyID != keyID {
		return nil, newError(CodeKeyIDMismatch, "payload key_id does not match envelope", nil)
	}
	// Now that we have the authenticated Payload.IssuedAt, enforce the key's
	// issuance window against it.
	if err := v.ring.CheckKeyPolicy(entry, payload.IssuedAt); err != nil {
		return nil, err
	}
	// Canonical equality: the carried bytes must be exactly the canonical
	// encoding of the decoded payload. This removes any ambiguity between the
	// signed bytes and the interpreted value (e.g. non-canonical key order or
	// insignificant whitespace slipped past the signature). Compared in
	// constant time to avoid leaking where they differ.
	recanon, err := CanonicalBytes(payload)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(recanon, canonical) != 1 {
		return nil, newError(CodeNonCanonicalPayload, "payload bytes are not canonical", nil)
	}

	return &VerifyResult{Payload: payload, KeyID: keyID, Canonical: canonical}, nil
}
