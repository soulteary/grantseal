package issuer

import (
	"encoding/base64"
	"fmt"
	"time"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

// BuildRevocationList signs a legacy schema 1 list with Ed25519. It carries
// no sequence or expiry. SDK callers must allow Ed25519 and opt in through
// RevocationPolicy.AllowLegacyV1. CLI verify rejects these lists.
//
// Deprecated: Use DocumentSigner.SignRevocations for schema 2 lists.
func BuildRevocationList(s *Signer, revokedIDs []string) (*license.RevocationEnvelope, error) {
	if s == nil {
		return nil, fmt.Errorf("issuer: nil signer")
	}
	rl := &license.RevocationList{
		SchemaVersion: 1,
		IssuedAt:      time.Now().UTC(),
		KeyID:         s.KeyID(),
		RevokedIDs:    dedupeNonEmpty(revokedIDs),
	}
	canonical, err := license.CanonicalRevocationBytes(rl)
	if err != nil {
		return nil, fmt.Errorf("issuer: canonical revocation: %w", err)
	}
	// Legacy v1 signs the bare canonical bytes (no domain separation).
	sig := s.SignCanonical(canonical)
	return &license.RevocationEnvelope{
		Algorithm: license.AlgorithmEd25519,
		KeyID:     s.KeyID(),
		Payload:   base64.URLEncoding.EncodeToString(canonical),
		Signature: base64.URLEncoding.EncodeToString(sig),
	}, nil
}

// RevocationListOptions defines a schema 2 list in a v2 or v3 envelope.
// Keep ListID stable and increase the positive Sequence on every publication,
// including across key rotations. ExpiresAt must be later than IssuedAt.
type RevocationListOptions struct {
	ListID     string
	Sequence   uint64
	IssuedAt   time.Time
	ExpiresAt  time.Time
	RevokedIDs []string
}

// BuildRevocationListV2 signs a schema 2 list in a v2 Ed25519 envelope.
// To reject replay across restarts, clients must preserve the highest
// accepted sequence for the pinned list in trusted persistent storage.
func BuildRevocationListV2(s *Signer, opts RevocationListOptions) (*license.RevocationEnvelope, error) {
	if s == nil {
		return nil, fmt.Errorf("issuer: nil signer")
	}
	canonical, err := revocationPayload(s.KeyID(), opts)
	if err != nil {
		return nil, err
	}
	sig := SignRevocationBytes(s, canonical)
	return &license.RevocationEnvelope{
		Algorithm: license.AlgorithmEd25519,
		KeyID:     s.KeyID(),
		Payload:   base64.URLEncoding.EncodeToString(canonical),
		Signature: base64.URLEncoding.EncodeToString(sig),
	}, nil
}

// The v2 and v3 envelopes use the same replay-resistant list body.
func revocationPayload(keyID string, opts RevocationListOptions) ([]byte, error) {
	if opts.ListID == "" {
		return nil, fmt.Errorf("issuer: revocation list_id required")
	}
	if opts.Sequence == 0 {
		return nil, fmt.Errorf("issuer: revocation sequence must be > 0")
	}
	issued := opts.IssuedAt.UTC()
	if issued.IsZero() {
		return nil, fmt.Errorf("issuer: revocation issued_at required")
	}
	expires := opts.ExpiresAt.UTC()
	if !expires.After(issued) {
		return nil, fmt.Errorf("issuer: revocation expires_at must be after issued_at")
	}
	exp := expires
	rl := &license.RevocationList{
		SchemaVersion: license.RevocationSchemaVersion,
		ListID:        opts.ListID,
		Sequence:      opts.Sequence,
		IssuedAt:      issued,
		ExpiresAt:     &exp,
		KeyID:         keyID,
		RevokedIDs:    dedupeNonEmpty(opts.RevokedIDs),
	}
	canonical, err := license.CanonicalRevocationBytes(rl)
	if err != nil {
		return nil, fmt.Errorf("issuer: canonical revocation: %w", err)
	}
	return canonical, nil
}

func dedupeNonEmpty(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
