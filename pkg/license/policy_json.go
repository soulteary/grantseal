package license

import (
	"encoding/json"
	"slices"
	"time"
)

// MaxSignaturePolicySize bounds a trusted signature policy document in bytes.
const MaxSignaturePolicySize = 16 << 10

// ParseSignaturePolicyJSON reads a trusted client configuration. Load it from
// an authenticated source independent of the documents being verified. The
// mode is required. An optional allowlist uses the exact CLI names returned
// by Algorithms. Retirement deadlines apply at verification time.
//
// All malformed or contradictory configurations return ErrSignaturePolicy
// via errors.Is, without including input data in the error.
func ParseSignaturePolicyJSON(data []byte) (SignaturePolicy, error) {
	// Decode field names exactly. Struct decoding accepts case-insensitive
	// matches, which could silently change a trusted policy.
	var fields map[string]json.RawMessage
	if err := decodeStrictJSON(data, &fields, MaxSignaturePolicySize); err != nil {
		return SignaturePolicy{}, denied()
	}
	var p SignaturePolicy
	var names []string
	var deadlines map[string]string
	for key, raw := range fields {
		switch key {
		case "mode":
			if json.Unmarshal(raw, &p.Mode) != nil {
				return SignaturePolicy{}, denied()
			}
		case "min_protocol_version":
			if json.Unmarshal(raw, &p.MinProtocolVersion) != nil || (p.MinProtocolVersion != 2 && p.MinProtocolVersion != 3) {
				return SignaturePolicy{}, denied()
			}
		case "allowed_algorithms":
			if json.Unmarshal(raw, &names) != nil || len(names) == 0 {
				return SignaturePolicy{}, denied()
			}
		case "retire_at":
			if json.Unmarshal(raw, &deadlines) != nil || deadlines == nil {
				return SignaturePolicy{}, denied()
			}
		default:
			return SignaturePolicy{}, denied()
		}
	}

	// Reuse the verifier's mode and protocol rules before applying the list
	// and deadlines. Unknown modes and impossible version floors match none.
	known := make(map[string]Algorithm)
	allowed := make(map[string]Algorithm)
	for _, info := range Algorithms() {
		known[info.Name] = info.Algorithm
		if p.check(info.Algorithm, time.Time{}) == nil {
			allowed[info.Name] = info.Algorithm
		}
	}
	if len(allowed) == 0 {
		return SignaturePolicy{}, denied()
	}
	for _, name := range names {
		alg, ok := allowed[name]
		if !ok || slices.Contains(p.AllowedAlgorithms, alg) {
			return SignaturePolicy{}, denied()
		}
		p.AllowedAlgorithms = append(p.AllowedAlgorithms, alg)
	}
	if deadlines != nil {
		p.RetireAt = make(map[Algorithm]time.Time, len(deadlines))
		for name, text := range deadlines {
			alg, knownName := known[name]
			cutoff, valid := parsePolicyCutoff(text)
			if !knownName || !valid {
				return SignaturePolicy{}, denied()
			}
			p.RetireAt[alg] = cutoff
		}
	}
	return p, nil
}

// time.Parse also accepts single-digit hours, comma fractions, overflowing
// zone fields and precision beyond nanoseconds. Reject those spellings so
// clients agree on the exact instant a suite becomes unavailable.
func parsePolicyCutoff(text string) (time.Time, bool) {
	const (
		hourEnd   = len("2006-01-02T15")
		secondEnd = len("2006-01-02T15:04:05")
	)
	t, err := time.Parse(time.RFC3339Nano, text)
	if err != nil || t.IsZero() || len(text) <= secondEnd || text[hourEnd] != ':' {
		return time.Time{}, false
	}
	end := len(text) - 1
	if text[end] != 'Z' {
		end = len(text) - len("+00:00")
		if text[end+1:end+3] > "23" || text[end+4:] > "59" {
			return time.Time{}, false
		}
	}
	if text[secondEnd] == ',' || end > secondEnd+len(".000000000") {
		return time.Time{}, false
	}
	return t.UTC(), true
}
