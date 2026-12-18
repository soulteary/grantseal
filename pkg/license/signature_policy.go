package license

import (
	"crypto/fips140"
	"maps"
	"slices"
	"time"

	"github.com/soulteary/grantseal/v2/internal/suite"
)

// Algorithm.Valid is intentionally scoped to the frozen v2 envelope. Use
// Algorithms to discover the explicit protocol/algorithm pairs instead.
const (
	AlgorithmMLDSA44 Algorithm = suite.MLDSA44
	AlgorithmMLDSA65 Algorithm = suite.MLDSA65
	AlgorithmMLDSA87 Algorithm = suite.MLDSA87
	AlgorithmHybrid  Algorithm = suite.Hybrid
)

// AlgorithmInfo sizes count raw bytes (private seeds, not expanded keys).
type AlgorithmInfo struct {
	Available       bool      `json:"available"`
	Name            string    `json:"name"`
	Algorithm       Algorithm `json:"algorithm"`
	ProtocolVersion int       `json:"protocol_version"`
	PublicKeySize   int       `json:"public_key_size"`
	PrivateKeySize  int       `json:"private_key_size"`
	SignatureSize   int       `json:"signature_size"`
}

// Algorithms lists the known suites, not a promise that the linked Go
// cryptographic module permits their use. Unavailable primitives return errors.
func Algorithms() []AlgorithmInfo {
	out := []AlgorithmInfo{
		{Name: "ed25519", Algorithm: AlgorithmEd25519, ProtocolVersion: 2},
		{Name: "ml-dsa-44", Algorithm: AlgorithmMLDSA44, ProtocolVersion: 3},
		{Name: "ml-dsa-65", Algorithm: AlgorithmMLDSA65, ProtocolVersion: 3},
		{Name: "ml-dsa-87", Algorithm: AlgorithmMLDSA87, ProtocolVersion: 3},
		{Name: "hybrid", Algorithm: AlgorithmHybrid, ProtocolVersion: 3},
	}
	for i := range out {
		a := &out[i]
		a.Available = a.Algorithm == AlgorithmEd25519 || fips140.Version() != "v1.0.0"
		a.PublicKeySize, a.PrivateKeySize, a.SignatureSize, _ = suite.Sizes(string(a.Algorithm))
	}
	return out
}

// ParseAlgorithm accepts CLI names and exact wire identifiers. Documents must
// carry exact wire identifiers, never aliases.
func ParseAlgorithm(name string) (Algorithm, error) {
	for _, a := range Algorithms() {
		if a.Name == name || string(a.Algorithm) == name {
			return a.Algorithm, nil
		}
	}
	return "", newError(CodeUnsupportedAlgorithm, "unknown signature algorithm", nil)
}

func (a Algorithm) isV3() bool {
	switch a {
	case AlgorithmMLDSA44, AlgorithmMLDSA65, AlgorithmMLDSA87, AlgorithmHybrid:
		return true
	}
	return false
}

// PolicyMode specifies which signatures the client accepts. [LegacyOnly]
// permits Ed25519 protocol v2, [LegacyCompatible] permits both protocols,
// [RequirePostQuantum] permits all v3 suites, and [RequireHybrid] permits
// only the composite suite. A signed document cannot change the mode.
type PolicyMode string

const (
	LegacyOnly         PolicyMode = "legacy-only"
	LegacyCompatible   PolicyMode = "legacy-compatible"
	RequirePostQuantum PolicyMode = "require-post-quantum"
	RequireHybrid      PolicyMode = "require-hybrid"
)

// The v2 module defaults to ML-DSA-65 for issuance and requires a v3
// post-quantum suite for verification. An unavailable algorithm is an error.
// These defaults do not give an empty SignaturePolicy any meaning.
const (
	DefaultAlgorithm  Algorithm  = AlgorithmMLDSA65
	DefaultPolicyMode PolicyMode = RequirePostQuantum
)

// SignaturePolicy combines trusted client restrictions. A zero policy rejects
// all signatures. A nil AllowedAlgorithms permits every suite allowed by Mode,
// while an empty non-nil slice permits none. RetireAt excludes a suite at and
// after its cutoff in trusted verification time. Retire the hybrid suite
// separately from its standalone components.
type SignaturePolicy struct {
	Mode               PolicyMode
	MinProtocolVersion int
	AllowedAlgorithms  []Algorithm
	RetireAt           map[Algorithm]time.Time
}

// ParsePolicy returns the named preset. Empty and unknown modes fail closed.
func ParsePolicy(name string) (SignaturePolicy, error) {
	policy := SignaturePolicy{Mode: PolicyMode(name)}
	switch policy.Mode {
	case LegacyOnly, LegacyCompatible, RequirePostQuantum, RequireHybrid:
		return policy, nil
	}
	return SignaturePolicy{}, denied()
}

func denied() error {
	return newError(CodeSignaturePolicy, "signature policy rejected the document or configuration", nil)
}

func (p SignaturePolicy) check(alg Algorithm, now time.Time) error {
	version := 2
	if alg.isV3() {
		version = 3
	} else if alg != AlgorithmEd25519 {
		return newError(CodeUnsupportedAlgorithm, "unknown signature algorithm", nil)
	}
	switch p.Mode {
	case LegacyOnly:
		if version != 2 {
			return denied()
		}
	case LegacyCompatible:
	case RequirePostQuantum:
		if version != 3 {
			return denied()
		}
	case RequireHybrid:
		if alg != AlgorithmHybrid {
			return denied()
		}
	default:
		return denied()
	}
	if p.MinProtocolVersion != 0 && (p.MinProtocolVersion < 2 || version < p.MinProtocolVersion) {
		return denied()
	}
	for _, a := range p.AllowedAlgorithms {
		if !a.isV3() && a != AlgorithmEd25519 {
			return denied()
		}
	}
	if p.AllowedAlgorithms != nil && !slices.Contains(p.AllowedAlgorithms, alg) {
		return denied()
	}
	for a, t := range p.RetireAt {
		if (!a.isV3() && a != AlgorithmEd25519) || t.IsZero() || now.IsZero() || (alg == a && !now.Before(t)) {
			return denied()
		}
	}
	return nil
}

// WithSignaturePolicy snapshots the trusted settings, including maps and slices.
func WithSignaturePolicy(p SignaturePolicy) Option {
	p.AllowedAlgorithms = slices.Clone(p.AllowedAlgorithms)
	p.RetireAt = maps.Clone(p.RetireAt)
	return func(m *Manager) { m.policy = p }
}
