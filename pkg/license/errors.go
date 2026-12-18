// Package license verifies offline software licenses using trusted public keys.
//
// [NewManager] and [VerifyFile] default to [RequirePostQuantum]. This accepts
// protocol v3 with ML-DSA-44, ML-DSA-65, ML-DSA-87 or the composite suite
// requiring both ML-DSA-65 and Ed25519. To allow protocol v2 with Ed25519,
// explicitly select [LegacyOnly] or [LegacyCompatible] with [WithSignaturePolicy]
// or [VerifyFileWithPolicy].
//
// For authorization, use [Manager.Validate], [Manager.LoadAndValidate] or
// [VerifyFile]. Check the error and [ValidationResult.Valid] before granting
// access. Use [WithRequiredRevocation] on a manager to require a verified
// revocation list. Parsing or inspecting a license alone grants no rights.
package license

import "errors"

// Code is a stable, machine-readable license error code. These strings are part
// of the public contract and must remain stable across versions.
type Code string

const (
	CodeOK                    Code = "LICENSE_OK"
	CodeFileNotFound          Code = "LICENSE_FILE_NOT_FOUND"
	CodeFileTooLarge          Code = "LICENSE_FILE_TOO_LARGE"
	CodeMalformed             Code = "LICENSE_MALFORMED"
	CodeUnsupportedAlgorithm  Code = "LICENSE_UNSUPPORTED_ALGORITHM"
	CodeSignaturePolicy       Code = "LICENSE_SIGNATURE_POLICY"
	CodeMigrationDenied       Code = "LICENSE_MIGRATION_DENIED"
	CodeUnsupportedSchema     Code = "LICENSE_UNSUPPORTED_SCHEMA"
	CodeKeyUnknown            Code = "LICENSE_KEY_UNKNOWN"
	CodeKeyDisabled           Code = "LICENSE_KEY_DISABLED"
	CodeKeyRevoked            Code = "LICENSE_KEY_REVOKED"
	CodeSignatureInvalid      Code = "LICENSE_SIGNATURE_INVALID"
	CodeKeyIDMismatch         Code = "LICENSE_KEY_ID_MISMATCH"
	CodeInvalidEnum           Code = "LICENSE_INVALID_ENUM"
	CodeInvalidLimits         Code = "LICENSE_INVALID_LIMITS"
	CodeRevoked               Code = "LICENSE_REVOKED"
	CodeNotYetValid           Code = "LICENSE_NOT_YET_VALID"
	CodeExpired               Code = "LICENSE_EXPIRED"
	CodeClockRollback         Code = "LICENSE_CLOCK_ROLLBACK"
	CodeDeviceMismatch        Code = "LICENSE_DEVICE_MISMATCH"
	CodeProductMismatch       Code = "LICENSE_PRODUCT_MISMATCH"
	CodeVersionUnsupported    Code = "LICENSE_VERSION_UNSUPPORTED"
	CodeLimitExceeded         Code = "LICENSE_LIMIT_EXCEEDED"
	CodeStateIntegrityFailure Code = "LICENSE_STATE_INTEGRITY_FAILURE"

	// CodeProductRequired is returned when validation is not scoped to a
	// product (empty ProductID) and the Manager was not explicitly configured
	// with WithUnscopedProductValidation. Fail-closed: an unscoped validation
	// could authorize a license issued for a different product.
	CodeProductRequired Code = "LICENSE_PRODUCT_REQUIRED"
	// CodeNonCanonicalPayload is returned when a signed payload's carried bytes
	// are not the canonical encoding of the payload. The signature may be
	// valid, but non-canonical bytes are rejected to remove any ambiguity
	// between what was signed and what is interpreted.
	CodeNonCanonicalPayload Code = "LICENSE_NON_CANONICAL_PAYLOAD"

	// Revocation v2 replay-resistance codes. These distinguish a revocation
	// list's cryptographic authenticity (still CodeSignatureInvalid etc.) from
	// its distribution freshness and local anti-replay state.
	//
	// CodeRevocationRequired means a configured signed list is missing or unverified.
	CodeRevocationRequired Code = "LICENSE_REVOCATION_REQUIRED"
	// CodeRevocationListMismatch indicates that a signed list has a different
	// identity from the one required by the client's trusted policy.
	CodeRevocationListMismatch Code = "LICENSE_REVOCATION_LIST_MISMATCH"
	// CodeRevocationStale indicates a signed sequence below the configured
	// minimum or the highest sequence recorded in the local state store.
	CodeRevocationStale Code = "LICENSE_REVOCATION_STALE"
	// CodeRevocationFromFuture indicates an issue time beyond the allowed
	// clock skew. Pinned and required lists allow no skew.
	CodeRevocationFromFuture Code = "LICENSE_REVOCATION_FROM_FUTURE"
	// CodeRevocationExpired indicates an expired list or a MaxAge violation.
	// When checked, pinned and required lists expire at expires_at without skew.
	CodeRevocationExpired Code = "LICENSE_REVOCATION_EXPIRED"
	// CodeRevocationRollback is returned when a revocation list reuses a
	// previously seen sequence but carries a different payload digest, i.e. an
	// attempt to substitute content at an already-accepted sequence.
	CodeRevocationRollback Code = "LICENSE_REVOCATION_ROLLBACK"
	// CodeRevocationStateIntegrityFailure is returned when the local revocation
	// high-water state store is corrupt or fails its integrity (HMAC) check.
	CodeRevocationStateIntegrityFailure Code = "LICENSE_REVOCATION_STATE_INTEGRITY_FAILURE"

	// CodeLimitRequired is returned by strict limit checks (CheckLimitStrict /
	// RequireLimit) when the queried limit key is NOT declared by the license.
	// The default CheckLimit treats an undeclared limit as unlimited (returns
	// nil); the strict variants instead fail closed so a typo'd or forgotten
	// limit key cannot silently grant unlimited access.
	CodeLimitRequired Code = "LICENSE_LIMIT_REQUIRED"

	// CodeFeatureUnavailable is the single stable machine code emitted when a
	// feature gate fails (whether the feature is absent, insufficient, or the
	// result is not valid). Its wire string is "LICENSE_FEATURE_UNAVAILABLE".
	CodeFeatureUnavailable Code = "LICENSE_FEATURE_UNAVAILABLE"

	// CodeFeatureDenied is a backward-compatible Go identifier alias for
	// CodeFeatureUnavailable. It exists so existing callers that reference the
	// CodeFeatureDenied identifier keep compiling; it resolves to the SAME wire
	// string ("LICENSE_FEATURE_UNAVAILABLE"), so errors.Is/CodeOf comparisons
	// against either identifier match. It is NOT a distinct error code.
	CodeFeatureDenied = CodeFeatureUnavailable
)

// Error wraps a stable Code with a human-readable message and optional cause.
// It never carries sensitive data (private keys, full raw hardware values).
type Error struct {
	Code    Code
	Message string
	cause   error
}

func (e *Error) Error() string {
	if e == nil {
		return "<nil license error>"
	}
	if e.Message == "" {
		return string(e.Code)
	}
	return string(e.Code) + ": " + e.Message
}

func (e *Error) Unwrap() error { return e.cause }

// newError builds a *Error with the given code, message and optional cause.
func newError(code Code, message string, cause error) *Error {
	return &Error{Code: code, Message: message, cause: cause}
}

// Is enables errors.Is comparisons by Code, so callers can match sentinel
// errors below regardless of the wrapped message/cause.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	if !ok {
		return false
	}
	return e.Code == t.Code
}

// Sentinel errors for errors.Is matching. Each carries only its Code.
var (
	ErrFileNotFound          = &Error{Code: CodeFileNotFound}
	ErrFileTooLarge          = &Error{Code: CodeFileTooLarge}
	ErrMalformed             = &Error{Code: CodeMalformed}
	ErrUnsupportedAlgorithm  = &Error{Code: CodeUnsupportedAlgorithm}
	ErrSignaturePolicy       = &Error{Code: CodeSignaturePolicy}
	ErrMigrationDenied       = &Error{Code: CodeMigrationDenied}
	ErrUnsupportedSchema     = &Error{Code: CodeUnsupportedSchema}
	ErrKeyUnknown            = &Error{Code: CodeKeyUnknown}
	ErrKeyDisabled           = &Error{Code: CodeKeyDisabled}
	ErrKeyRevoked            = &Error{Code: CodeKeyRevoked}
	ErrSignatureInvalid      = &Error{Code: CodeSignatureInvalid}
	ErrKeyIDMismatch         = &Error{Code: CodeKeyIDMismatch}
	ErrInvalidEnum           = &Error{Code: CodeInvalidEnum}
	ErrInvalidLimits         = &Error{Code: CodeInvalidLimits}
	ErrRevoked               = &Error{Code: CodeRevoked}
	ErrNotYetValid           = &Error{Code: CodeNotYetValid}
	ErrExpired               = &Error{Code: CodeExpired}
	ErrClockRollback         = &Error{Code: CodeClockRollback}
	ErrDeviceMismatch        = &Error{Code: CodeDeviceMismatch}
	ErrProductMismatch       = &Error{Code: CodeProductMismatch}
	ErrVersionUnsupported    = &Error{Code: CodeVersionUnsupported}
	ErrFeatureUnavailable    = &Error{Code: CodeFeatureUnavailable}
	ErrLimitExceeded         = &Error{Code: CodeLimitExceeded}
	ErrStateIntegrityFailure = &Error{Code: CodeStateIntegrityFailure}
	ErrProductRequired       = &Error{Code: CodeProductRequired}
	ErrNonCanonicalPayload   = &Error{Code: CodeNonCanonicalPayload}

	ErrRevocationListMismatch          = &Error{Code: CodeRevocationListMismatch}
	ErrRevocationRequired              = &Error{Code: CodeRevocationRequired}
	ErrRevocationStale                 = &Error{Code: CodeRevocationStale}
	ErrRevocationFromFuture            = &Error{Code: CodeRevocationFromFuture}
	ErrRevocationExpired               = &Error{Code: CodeRevocationExpired}
	ErrRevocationRollback              = &Error{Code: CodeRevocationRollback}
	ErrRevocationStateIntegrityFailure = &Error{Code: CodeRevocationStateIntegrityFailure}
	ErrLimitRequired                   = &Error{Code: CodeLimitRequired}

	// ErrFeatureDenied is a backward-compatible alias for ErrFeatureUnavailable.
	// Both carry the same wire code ("LICENSE_FEATURE_UNAVAILABLE"), so
	// errors.Is against either matches. Prefer ErrFeatureUnavailable in new code.
	ErrFeatureDenied = ErrFeatureUnavailable
)

// CodeOf extracts the stable Code from any error, returning "" if the error is
// not a license *Error.
func CodeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}
