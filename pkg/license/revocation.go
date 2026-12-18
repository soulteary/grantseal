package license

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// RevocationProvider reports whether a given license_id has been revoked. It is
// consulted during validation; a nil provider means "nothing revoked".
type RevocationProvider interface {
	IsRevoked(licenseID string) bool
}

// RevocationList is the signed body of an offline revocation list. It is
// authenticated exactly like a license: canonicalized, signed with the issuer's
// selected signing key (revocation domain), and verified client-side
// against the KeyRing.
//
// Schema v2 adds replay-resistance metadata over the legacy v1 shape:
//   - Sequence: a monotonically increasing publication counter. Clients keep a
//     local high-water mark and reject any list with a lower sequence (replay).
//   - ExpiresAt: the instant after which this distribution is considered too
//     stale to trust (defense against indefinitely serving an old list).
//   - ListID: a stable identifier for the logical list, allowing multiple
//     independent lists to keep separate high-water marks.
//
// v1 lists (SchemaVersion == 1, no sequence/expires_at) are rejected by default
// and only accepted via RevocationPolicy.AllowLegacyV1 (or, more legibly, the
// RevocationPolicy.AllowLegacyV1Revocation helper).
type RevocationList struct {
	SchemaVersion int        `json:"schema_version"`
	ListID        string     `json:"list_id,omitempty"`
	Sequence      uint64     `json:"sequence,omitempty"`
	IssuedAt      time.Time  `json:"issued_at"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	KeyID         string     `json:"key_id"`
	RevokedIDs    []string   `json:"revoked_license_ids"`
}

// RevocationEnvelope wraps a signed revocation list on the wire.
type RevocationEnvelope struct {
	Algorithm Algorithm `json:"algorithm"`
	KeyID     string    `json:"key_id"`
	Payload   string    `json:"payload"`   // Base64URL(canonical revocation list)
	Signature string    `json:"signature"` // Base64URL(ed25519 signature)
}

// signedRevocation is the concrete RevocationProvider produced after verifying
// a RevocationEnvelope. Its lookup set is immutable after construction.
type signedRevocation struct {
	set       map[string]struct{}
	algorithm Algorithm
	legacyV1  bool
	info      RevocationInfo
}

// RevocationInfo describes one authenticated schema-2 list, including the
// suite that signed it. The sequence is scoped to ListID.
type RevocationInfo struct {
	ListID    string    `json:"list_id"`
	Sequence  uint64    `json:"sequence"`
	KeyID     string    `json:"key_id"`
	Algorithm Algorithm `json:"algorithm"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// VerifiedRevocationInfo returns a snapshot of the signed metadata from a
// successful schema-2 load. It returns false for legacy v1 and custom providers.
// This accessor does not recheck freshness or update replay state.
func VerifiedRevocationInfo(provider RevocationProvider) (RevocationInfo, bool) {
	s, ok := provider.(*signedRevocation)
	if !ok || s == nil || s.legacyV1 {
		return RevocationInfo{}, false
	}
	return s.info, true
}

// IsRevoked reports whether licenseID is present in the verified list.
func (s *signedRevocation) IsRevoked(licenseID string) bool {
	if s == nil {
		return false
	}
	_, ok := s.set[licenseID]
	return ok
}

// CanonicalRevocationBytes returns the deterministic canonical bytes of a
// revocation list, used by issuers for signing and by the client for
// verification.
func CanonicalRevocationBytes(rl *RevocationList) ([]byte, error) { return canonicalRevocation(rl) }

// canonicalRevocation returns deterministic bytes for signing/verification.
func canonicalRevocation(rl *RevocationList) ([]byte, error) {
	raw, err := json.Marshal(rl)
	if err != nil {
		return nil, newError(CodeMalformed, "marshal revocation list", err)
	}
	var tree any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&tree); err != nil {
		return nil, newError(CodeMalformed, "decode revocation tree", err)
	}
	var buf bytes.Buffer
	if err := encodeCanonical(&buf, tree); err != nil {
		return nil, newError(CodeMalformed, "encode canonical revocation", err)
	}
	return buf.Bytes(), nil
}

// ParseRevocationEnvelope decodes a revocation envelope from JSON.
func ParseRevocationEnvelope(data []byte) (*RevocationEnvelope, error) {
	if len(data) == 0 {
		return nil, newError(CodeMalformed, "empty revocation data", nil)
	}
	if len(data) > MaxRevocationFileSize {
		return nil, newError(CodeFileTooLarge, "revocation data exceeds size cap", nil)
	}
	var env RevocationEnvelope
	if err := decodeStrictJSON(data, &env, MaxRevocationFileSize); err != nil {
		return nil, err
	}
	if env.Algorithm == "" || env.KeyID == "" || env.Payload == "" || env.Signature == "" {
		return nil, newError(CodeMalformed, "revocation envelope missing fields", nil)
	}
	return &env, nil
}

// RevocationPolicy configures how a revocation list is accepted. The zero value
// is safe and strict: v2 freshness (issued_at/expires_at) is enforced, v1 lists
// are rejected, and MaxAge/ClockSkew fall back to sane defaults.
type RevocationPolicy struct {
	// ClockSkew tolerates minor clock drift when checking issued_at/expires_at.
	// Non-positive uses DefaultClockSkew.
	ClockSkew time.Duration
	// MaxAge, when > 0, additionally rejects a list whose issued_at is older
	// than now-MaxAge even if it has not reached expires_at. Zero disables the
	// extra age bound (expires_at is still enforced).
	MaxAge time.Duration
	// StateStore, when set, enables local high-water anti-replay: the accepted
	// sequence/digest is persisted and future lists must not regress.
	StateStore RevocationStateStore
	// AllowLegacyV1 opts INTO accepting legacy v1 revocation lists (no
	// sequence/expires_at, no replay resistance). Default false: v1 is rejected
	// with CodeUnsupportedSchema. Only enable for migration windows. Prefer the
	// AllowLegacyV1Revocation constructor helper for a self-documenting call site.
	AllowLegacyV1 bool
	// RequireFresh reports whether the v2 issued_at/expires_at freshness window
	// is enforced. The production default is true, and the zero value of
	// RevocationPolicy resolves to true, so freshness is enforced unless a caller
	// explicitly relaxes it via WithoutFreshness (e.g. offline replay of an
	// archived list). Setting this field to false directly is fail-closed and
	// does NOT by itself disable freshness — use WithoutFreshness for the
	// deliberate opt-out, which also sets this field to false so it mirrors the
	// resolved value. Relaxing freshness never disables signature authenticity or
	// anti-replay state checks.
	RequireFresh bool

	// relaxFresh, when true, means the caller explicitly opted out of freshness.
	// It exists because a plain bool cannot distinguish "unset" (which must
	// resolve to the strict default true) from "explicitly false"; the exported
	// RequireFresh field mirrors the resolved value.
	relaxFresh bool

	// Distinguish omitted list restrictions from explicitly invalid ones.
	listPinned  bool
	listID      string
	minSequence uint64
}

// WithList returns a policy requiring an exact signed list ID and an inclusive
// minimum sequence. Supply both from trusted client configuration. Empty IDs,
// surrounding whitespace and a zero minimum cause the loader to reject the
// list. Legacy v1 lists lack these fields and are always rejected in this mode.
// With freshness enabled (the default), such a list must be current in
// [issued_at, expires_at) without clock skew before advancing replay state.
// Use StateStore as well to remember later sequences across updates.
func (p RevocationPolicy) WithList(listID string, minSequence uint64) RevocationPolicy {
	p.listPinned = true
	p.listID = listID
	p.minSequence = minSequence
	return p
}

func (p RevocationPolicy) checkList(listID string, sequence uint64) error {
	if !p.listPinned {
		return nil
	}
	if p.listID == "" || strings.TrimSpace(p.listID) != p.listID || p.minSequence == 0 {
		return newError(CodeMalformed, "invalid revocation list policy", nil)
	}
	if p.listID != listID {
		return newError(CodeRevocationListMismatch, "unexpected revocation list ID", nil)
	}
	if sequence < p.minSequence {
		return newError(CodeRevocationStale, "revocation sequence below required minimum", nil)
	}
	return nil
}

func (p RevocationPolicy) skew() time.Duration {
	if p.ClockSkew > 0 {
		return p.ClockSkew
	}
	return DefaultClockSkew
}

// requireFresh resolves whether the v2 freshness window must be enforced. It is
// fail-closed: freshness is required unless the caller explicitly relaxed it via
// RevocationPolicy{RequireFresh: false, ...} routed through a relaxing helper, so
// the zero value and any policy that does not touch freshness stays strict.
func (p RevocationPolicy) requireFresh() bool {
	return !p.relaxFresh
}

// AllowLegacyV1Revocation returns a copy of the policy that opts INTO accepting
// legacy v1 revocation lists (no sequence/expires_at, no replay resistance).
// This is the self-documenting equivalent of setting RevocationPolicy.AllowLegacyV1
// to true, intended for explicit migration windows. It is fail-closed by
// default: without this opt-in a v1 list is rejected with CodeUnsupportedSchema.
func (p RevocationPolicy) AllowLegacyV1Revocation() RevocationPolicy {
	p.AllowLegacyV1 = true
	return p
}

// WithoutFreshness returns a copy of the policy with the v2 freshness window
// (issued_at/expires_at) disabled. Use it only for deliberate offline replay of
// an archived list; signature authenticity and anti-replay state checks still
// apply. The default policy enforces freshness.
func (p RevocationPolicy) WithoutFreshness() RevocationPolicy {
	p.relaxFresh = true
	p.RequireFresh = false
	return p
}

// RevocationState is the local anti-replay high-water record for a logical
// revocation list. It records the highest accepted sequence, that list's
// issued_at, and a digest of the accepted canonical payload so a reused
// sequence with different content is detected.
type RevocationState struct {
	ListID        string    `json:"list_id"`
	Sequence      uint64    `json:"sequence"`
	IssuedAt      time.Time `json:"issued_at"`
	PayloadDigest string    `json:"payload_digest"` // hex(sha256(canonical))
}

// RevocationStateStore persists the anti-replay high-water mark for revocation
// lists. Implementations must be safe for concurrent use.
//
// SINGLE-PROCESS WRITER: the concurrency guarantees below hold WITHIN A SINGLE
// PROCESS. FileRevocationStateStore coordinates multiple in-process instances
// that share a path via a package-level per-path lock, but it does NOT take an
// OS-level file lock, so it is NOT safe against concurrent writers in SEPARATE
// processes writing the same file. Deploy a single writer process for the
// revocation state file. FileRevocationStateStore is the reference
// implementation for development, single-process, or single-writer deployments;
// it is NOT a multi-writer production backend.
//
// IMPLEMENTING A CROSS-PROCESS BACKEND: to run more than one writer process (or
// multiple instances) against shared state, implement this interface yourself
// over a store that offers atomic compare-and-set, and back
// CheckAndSaveRevocationState with a transaction that is SERIALIZABLE
// (linearizable) ACROSS PROCESSES — not merely within one process. grantseal
// stays zero-dependency and ships no OS file lock or DB driver, so the durable
// cross-process coordination is the caller's responsibility. Sketches:
//   - SQLite: one transaction doing SELECT then
//     UPDATE ... WHERE sequence < ? (or a UNIQUE constraint plus
//     INSERT OR IGNORE) so a losing writer cannot regress the mark.
//   - Redis: WATCH/MULTI optimistic locking, or a Lua script performing the
//     compare-and-set atomically.
//   - RDBMS: SELECT ... FOR UPDATE inside a transaction.
//
// Any backend MUST reproduce the exact classification semantics of the shipped
// stores (see classifyRevocationTransition): no prior state or a strictly
// higher sequence advances the mark (write); the same sequence with the same
// digest is idempotent (no write, nil error); the same sequence with a
// different digest is CodeRevocationRollback; a strictly lower sequence is
// CodeRevocationStale. The whole read->classify->write decision must be atomic
// so concurrent callers cannot lose updates or regress the high-water mark.
type RevocationStateStore interface {
	// LoadRevocationState returns the stored state for listID, or (nil, nil) if
	// none exists. A corrupt/tampered store returns
	// CodeRevocationStateIntegrityFailure.
	LoadRevocationState(listID string) (*RevocationState, error)
	// SaveRevocationState atomically persists st (keyed by st.ListID).
	SaveRevocationState(st *RevocationState) error
	// CheckAndSaveRevocationState performs the entire anti-replay decision for
	// `next` ATOMICALLY within a single critical section: it reads the existing
	// state for next.ListID (verifying store integrity), compares list identity
	// / sequence / payload digest, classifies the outcome, and — only when the
	// list advances the high-water mark — persists `next`. This is the method
	// authorization paths must use so a concurrent load+compare+save cannot lose
	// updates or regress the mark.
	//
	// `next` must carry the caller-computed PayloadDigest (hex(sha256(canonical)))
	// alongside ListID/Sequence/IssuedAt. Outcomes (stable codes preserved):
	//   - no prior state, or a strictly higher sequence: persist `next`, return nil.
	//   - same sequence AND same digest: idempotent re-acceptance, return nil
	//     WITHOUT rewriting (the stored mark is unchanged).
	//   - same sequence but DIFFERENT digest: CodeRevocationRollback, no write.
	//   - strictly lower sequence: CodeRevocationStale, no write.
	//   - existing state fails its integrity check: CodeRevocationStateIntegrityFailure,
	//     no write (the corrupt state is never silently overwritten).
	CheckAndSaveRevocationState(next *RevocationState) error
}

// classifyRevocationTransition compares an existing high-water state against a
// candidate `next` (same list_id) and reports whether `next` should be
// persisted, or the stable error explaining the rejection. It is a pure helper
// shared by every store's atomic transaction so the classification is
// identical across implementations. A nil `prev` means no prior state (accept).
//
// write == true means the caller should persist `next`; write == false with a
// nil error means an idempotent re-acceptance (same seq + same digest) that
// requires no write. A non-nil error is a rejection (stale/rollback).
func classifyRevocationTransition(prev, next *RevocationState) (write bool, err error) {
	if next == nil {
		return false, newError(CodeRevocationStateIntegrityFailure, "nil revocation state", nil)
	}
	if prev == nil {
		return true, nil
	}
	if next.Sequence < prev.Sequence {
		return false, newError(CodeRevocationStale, "revocation sequence older than last accepted", nil)
	}
	if next.Sequence == prev.Sequence {
		if prev.PayloadDigest != next.PayloadDigest {
			return false, newError(CodeRevocationRollback, "revocation sequence reused with different content", nil)
		}
		// Idempotent: identical sequence and digest already recorded.
		return false, nil
	}
	// Strictly higher sequence advances the high-water mark.
	return true, nil
}

// LoadRevocationList verifies a revocation envelope against the ring and returns
// a RevocationProvider using the default strict policy: v2 required, v1
// rejected, no local state store. Signature verification uses the revocation
// signing domain and canonical-equality checks. For replay resistance or v1
// opt-in, use LoadRevocationListWithPolicy.
func LoadRevocationList(ring *KeyRing, data []byte, now time.Time) (RevocationProvider, error) {
	return LoadRevocationListWithPolicy(ring, data, now, RevocationPolicy{RequireFresh: true})
}

// LoadRevocationListWithPolicy verifies a revocation envelope and applies the
// given policy (list restrictions, freshness, replay, v1 opt-in). On success it returns
// a RevocationProvider whose membership set is the verified list, and (when a
// StateStore is configured) advances the local high-water mark.
//
// Acceptance conditions for a v2 list:
//   - Ed25519 signature valid over the revocation signing domain + canonical
//     bytes, key known/enabled/in-window.
//   - Carried bytes are exactly canonical (no ambiguity).
//   - schema_version == RevocationSchemaVersion, key_id matches envelope,
//     entry count within MaxRevokedIDs.
//   - Structural v2 invariants (validateRevocationV2Static, enforced
//     unconditionally regardless of freshness): non-empty list_id, sequence > 0,
//     non-zero issued_at, non-nil expires_at, expires_at after issued_at.
//   - WithList requires the configured list ID and a sequence at or above
//     the configured floor, even on first installation. Its freshness
//     window is strictly [issued_at, expires_at), without skew.
//   - When freshness is required (default; relaxable via WithoutFreshness):
//     issued_at <= now + skew (not from the future); now <= expires_at + skew
//     (not expired); and, when MaxAge > 0, issued_at >= now - MaxAge.
//   - With a StateStore: sequence >= stored high-water; a reused sequence must
//     carry the same payload digest; on success the high-water mark is advanced.
//
// List identity and sequence are checked after signature and structural
// validation, before freshness checks and any replay state update.
func LoadRevocationListWithPolicy(ring *KeyRing, data []byte, now time.Time, pol RevocationPolicy) (RevocationProvider, error) {
	return LoadRevocationListWithSignaturePolicy(ring, data, now, pol, SignaturePolicy{Mode: LegacyOnly})
}

// LoadRevocationListWithSignaturePolicy authenticates both the suite and
// purpose before advancing the existing list's replay high-water mark.
func LoadRevocationListWithSignaturePolicy(ring *KeyRing, data []byte, now time.Time, pol RevocationPolicy, policy SignaturePolicy) (RevocationProvider, error) {
	if ring == nil {
		return nil, newError(CodeKeyUnknown, "missing revocation key ring", nil)
	}
	// Resolve the exported RequireFresh field to the value actually enforced so
	// it never misreports (fail-closed: only WithoutFreshness relaxes it).
	pol.RequireFresh = pol.requireFresh()
	now = now.UTC()
	if policy.Mode != LegacyOnly {
		e, err := parseDocument(data, PurposeRevocation)
		if err != nil {
			return nil, err
		}
		if e != nil {
			raw, key, err := e.authenticate(ring, now, policy)
			if err != nil {
				return nil, err
			}
			rl, _, err := decodeRevocation(raw, e.KeyID, false)
			if err != nil {
				return nil, err
			}
			if rl.SchemaVersion != RevocationSchemaVersion {
				return nil, newError(CodeUnsupportedSchema, "v3 requires current revocation claims", nil)
			}
			if err := ring.CheckKeyPolicy(key, rl.IssuedAt); err != nil {
				return nil, err
			}
			return acceptList(rl, raw, now, pol, e.Algorithm)
		}
	}
	env, err := ParseRevocationEnvelope(data)
	if err != nil {
		return nil, err
	}
	if !env.Algorithm.Valid() {
		return nil, newError(CodeUnsupportedAlgorithm, "unsupported algorithm "+string(env.Algorithm), nil)
	}
	if err := policy.check(env.Algorithm, now); err != nil {
		return nil, err
	}
	entry, err := ring.Lookup(env.KeyID, now)
	if err != nil {
		return nil, err
	}
	canonical, err := base64.URLEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, newError(CodeMalformed, "invalid base64 revocation payload", err)
	}
	sig, err := base64.URLEncoding.DecodeString(env.Signature)
	if err != nil {
		return nil, newError(CodeMalformed, "invalid base64 revocation signature", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, newError(CodeSignatureInvalid, "bad revocation signature length", nil)
	}

	rl, legacySigned, err := verifyRevocationSignature(entry.PublicKey, canonical, sig, env.KeyID)
	if err != nil {
		return nil, err
	}

	// Legacy v1: only proceed when explicitly opted in. v1 carries no
	// freshness/replay metadata, so freshness and anti-replay are skipped.
	if rl.SchemaVersion == 1 {
		if !pol.AllowLegacyV1 || pol.listPinned || policy.MinProtocolVersion > 0 {
			return nil, newError(CodeUnsupportedSchema, "legacy v1 revocation list rejected by policy", nil)
		}
		return buildProvider(rl, AlgorithmEd25519)
	}

	// A v2 list MUST be signed with the v2 domain, never the legacy bare-bytes
	// input. Reject a v2-schema payload that only verified as legacy.
	if legacySigned {
		return nil, newError(CodeSignatureInvalid, "v2 revocation must use domain-separated signature", nil)
	}

	return acceptList(rl, canonical, now, pol, env.Algorithm)
}

func acceptList(rl *RevocationList, canonical []byte, now time.Time, pol RevocationPolicy, alg Algorithm) (RevocationProvider, error) {
	// v2 STRUCTURAL invariants are enforced UNCONDITIONALLY, before any
	// time-relative freshness check and regardless of WithoutFreshness. A
	// structurally malformed list is never trusted even when replaying an
	// archived distribution offline.
	if err := validateRevocationV2Static(rl); err != nil {
		return nil, err
	}
	if err := pol.checkList(rl.ListID, rl.Sequence); err != nil {
		return nil, err
	}
	if pol.requireFresh() {
		if err := checkRevocationFreshness(rl, now, pol); err != nil {
			return nil, err
		}
	}
	if err := checkRevocationReplay(rl, canonical, pol); err != nil {
		return nil, err
	}
	return buildProvider(rl, alg)
}

// validateRevocationV2Static enforces the schema-v2 structural invariants that
// hold independently of the current wall clock. It runs after signature
// authentication and strict decoding but BEFORE freshness/replay, and is NOT
// gated by RequireFresh/WithoutFreshness — a structurally malformed v2 list is
// rejected even for deliberate offline replay of an archived distribution.
//
// All structural violations map to the existing CodeMalformed (no new stable
// code is introduced). schema_version/key_id/entry-cap relationships that were
// already enforced during signature verification are not re-checked here; this
// function owns the shape of a v2 body: identity, sequence, and the
// issued_at/expires_at ordering (but not their comparison against `now`, which
// remains in checkRevocationFreshness). Per the current protocol individual
// revoked-ID emptiness/duplication is handled by buildProvider (empty IDs
// dropped), so no additional per-ID rejection is added here.
func validateRevocationV2Static(rl *RevocationList) error {
	if rl.SchemaVersion != RevocationSchemaVersion {
		return newError(CodeMalformed, "v2 revocation list requires schema_version 2", nil)
	}
	if rl.ListID == "" {
		return newError(CodeMalformed, "v2 revocation list requires list_id", nil)
	}
	if rl.Sequence == 0 {
		return newError(CodeMalformed, "v2 revocation list requires sequence > 0", nil)
	}
	if rl.IssuedAt.IsZero() {
		return newError(CodeMalformed, "v2 revocation list requires issued_at", nil)
	}
	if rl.ExpiresAt == nil {
		return newError(CodeMalformed, "v2 revocation list requires expires_at", nil)
	}
	if !rl.ExpiresAt.After(rl.IssuedAt) {
		return newError(CodeMalformed, "revocation expires_at must be after issued_at", nil)
	}
	return nil
}

// verifyRevocationSignature checks the Ed25519 signature, decodes the list, and
// enforces canonical equality plus structural field checks common to both
// schema versions. It reports whether the signature verified only against the
// legacy (undomained) input so the caller can enforce that v2 payloads use
// domain separation. Trying both inputs here lets the schema-version policy be
// enforced AFTER authentication (a legitimately-signed v1 list is reported as
// CodeUnsupportedSchema rather than a signature error when not opted in).
func verifyRevocationSignature(pub ed25519.PublicKey, canonical, sig []byte, envKeyID string) (*RevocationList, bool, error) {
	legacySigned := false
	if !ed25519.Verify(pub, revocationSigningInput(canonical), sig) {
		if !ed25519.Verify(pub, canonical, sig) {
			return nil, false, newError(CodeSignatureInvalid, "revocation signature does not match", nil)
		}
		legacySigned = true
	}

	return decodeRevocation(canonical, envKeyID, legacySigned)
}

func decodeRevocation(canonical []byte, envKeyID string, legacySigned bool) (*RevocationList, bool, error) {
	var rl RevocationList
	dec := json.NewDecoder(bytes.NewReader(canonical))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rl); err != nil {
		return nil, false, newError(CodeMalformed, "decode revocation list", err)
	}
	// Canonical equality: re-encode and constant-time compare so the carried
	// bytes are unambiguously the canonical form of the decoded list.
	recanon, err := canonicalRevocation(&rl)
	if err != nil {
		return nil, false, err
	}
	if subtle.ConstantTimeCompare(recanon, canonical) != 1 {
		return nil, false, newError(CodeNonCanonicalPayload, "revocation payload bytes are not canonical", nil)
	}
	if rl.SchemaVersion != RevocationSchemaVersion && rl.SchemaVersion != 1 {
		return nil, false, newError(CodeUnsupportedSchema, "unsupported revocation schema", nil)
	}
	if rl.KeyID != envKeyID {
		return nil, false, newError(CodeKeyIDMismatch, "revocation payload key_id mismatch", nil)
	}
	if len(rl.RevokedIDs) > MaxRevokedIDs {
		return nil, false, newError(CodeFileTooLarge, "revocation list exceeds entry cap", nil)
	}
	return &rl, legacySigned, nil
}

// checkRevocationFreshness enforces the time-relative window for a v2 list
// (issued-in-the-future, expired, and the optional MaxAge bound). The purely
// structural invariants (expires_at present, issued_at non-zero, expires_at
// after issued_at) are enforced unconditionally by validateRevocationV2Static
// before this runs, so this function only compares against `now`. It is skipped
// when the caller opts out via WithoutFreshness.
func checkRevocationFreshness(rl *RevocationList, now time.Time, pol RevocationPolicy) error {
	if rl.ExpiresAt == nil {
		// Defensive: the static validator already guarantees a non-nil
		// expires_at for a v2 list; guard against a nil deref if this is ever
		// called on an unchecked list.
		return newError(CodeMalformed, "v2 revocation list requires expires_at", nil)
	}
	if pol.listPinned {
		if err := checkRequiredWindow(rl.IssuedAt, *rl.ExpiresAt, now); err != nil {
			return err
		}
	} else {
		skew := pol.skew()
		if rl.IssuedAt.After(now.Add(skew)) {
			return newError(CodeRevocationFromFuture, "revocation list issued in the future", nil)
		}
		if now.After(rl.ExpiresAt.Add(skew)) {
			return newError(CodeRevocationExpired, "revocation list has expired", nil)
		}
	}
	if pol.MaxAge > 0 && rl.IssuedAt.Before(now.Add(-pol.MaxAge)) {
		return newError(CodeRevocationExpired, "revocation list older than MaxAge", nil)
	}
	return nil
}

// checkRevocationReplay enforces the local high-water anti-replay contract when
// a StateStore is configured, and advances the mark on success. The whole
// read->classify->write decision is delegated to the store's atomic
// CheckAndSaveRevocationState so concurrent loads cannot regress the mark; this
// function only computes the candidate state (including the canonical payload
// digest) from the verified list.
func checkRevocationReplay(rl *RevocationList, canonical []byte, pol RevocationPolicy) error {
	if pol.StateStore == nil {
		return nil
	}
	next := &RevocationState{
		ListID:        rl.ListID,
		Sequence:      rl.Sequence,
		IssuedAt:      rl.IssuedAt,
		PayloadDigest: hex.EncodeToString(sha256Sum(canonical)),
	}
	return pol.StateStore.CheckAndSaveRevocationState(next)
}

func sha256Sum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

// buildProvider constructs the immutable membership provider from a verified list.
func buildProvider(rl *RevocationList, alg Algorithm) (RevocationProvider, error) {
	set := make(map[string]struct{}, len(rl.RevokedIDs))
	for _, id := range rl.RevokedIDs {
		if id != "" {
			set[id] = struct{}{}
		}
	}
	s := &signedRevocation{set: set, algorithm: alg, legacyV1: rl.SchemaVersion == 1}
	if !s.legacyV1 {
		// The static schema-2 check requires a non-nil expiry.
		s.info = RevocationInfo{
			ListID: rl.ListID, Sequence: rl.Sequence, KeyID: rl.KeyID,
			Algorithm: alg, IssuedAt: rl.IssuedAt, ExpiresAt: *rl.ExpiresAt,
		}
	}
	return s, nil
}

// StaticRevocation is a simple in-memory RevocationProvider for tests/embedding.
type StaticRevocation struct{ IDs map[string]struct{} }

// NewStaticRevocation builds a StaticRevocation from a list of license IDs.
func NewStaticRevocation(ids ...string) *StaticRevocation {
	m := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		m[id] = struct{}{}
	}
	return &StaticRevocation{IDs: m}
}

// IsRevoked reports membership in the static set.
func (s *StaticRevocation) IsRevoked(licenseID string) bool {
	if s == nil {
		return false
	}
	_, ok := s.IDs[licenseID]
	return ok
}
