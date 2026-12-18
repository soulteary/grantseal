package license

import (
	"crypto/subtle"
	"time"
)

// ValidationContext supplies the runtime facts needed to validate a license:
// the expected product, the running product version, the device fingerprint,
// and an optional revocation provider. Managers require ProductID by default.
// Version and device fields are required when the license constrains them.
type ValidationContext struct {
	// ProductID must match the license's product_id unless explicitly unscoped.
	ProductID string
	// ProductVersion is required for licenses with version constraints.
	ProductVersion string
	// DeviceFingerprint is the current device fingerprint (e.g.
	// "fp:v2:sha256:..."). Required when the license binds to devices
	// (mode != none).
	DeviceFingerprint string
	// Revocation overrides the provider set by [WithRevocation] for this call.
	// It remains subject to the manager's required-list policy.
	Revocation RevocationProvider
	// ClockSkew is the tolerance for license time checks. Non-positive values
	// use the manager's configured tolerance. Migration checks use zero skew.
	ClockSkew time.Duration
}

// validate runs the full policy pipeline against an already cryptographically
// verified payload. It is fail-closed and returns a stable error on every
// supported entry point rather than panicking. `now` is trusted time.
// `keyID` is the verified envelope key id, recorded into the result.
func validate(p *Payload, now time.Time, keyID string, ctx ValidationContext, editionFeatures map[Edition][]string) ValidationResult {
	// Manager.Validate resolves the application default. CheckMigration
	// deliberately supplies zero, including for maintenance deadlines.
	skew := ctx.ClockSkew

	// Pre-expiry gates run in a fixed priority order; the first failing gate
	// determines the reported code. Keep this order stable: callers depend on
	// which code wins when several constraints fail at once.
	for _, gate := range []func() Code{
		func() Code { return validateStaticGate(p) },
		func() Code { return validateIssuedAtGate(p, now, skew) },
		func() Code { return validateRevocationGate(p, ctx) },
		func() Code { return validateProductGate(p, ctx) },
		func() Code { return validateNotBeforeGate(p, now, skew) },
		func() Code { return checkVersion(p, ctx.ProductVersion, now, skew) },
		func() Code { return checkDevice(p, ctx.DeviceFingerprint) },
	} {
		if code := gate(); code != CodeOK {
			return invalidResult(code, now)
		}
	}
	// Record whether the running device matched the license binding. For
	// mode "none" there is no device constraint, so this is reported true.
	deviceMatched := true

	// Expiry + grace handling determines valid vs grace vs expired.
	status, graceUntil, code := evaluateExpiry(p, now, skew)
	if code != CodeOK {
		return invalidResult(code, now)
	}

	feats := effectiveFeatures(p, editionFeatures)
	limits := make(map[string]int64, len(p.Limits))
	for k, v := range p.Limits {
		limits[k] = v
	}

	return ValidationResult{
		status:        status,
		code:          CodeOK,
		licenseID:     p.LicenseID,
		serialNumber:  p.SerialNumber,
		productID:     p.ProductID,
		edition:       p.Edition,
		licenseType:   p.LicenseType,
		notBefore:     copyTime(p.NotBefore),
		expiresAt:     copyTime(p.ExpiresAt),
		graceUntil:    graceUntil,
		features:      feats,
		limits:        limits,
		checkedAt:     now,
		keyID:         keyID,
		deviceMatched: deviceMatched,
	}
}

// validateStaticGate runs value-level validation (enums, limits, required
// fields, license_type time semantics) and maps any failure to its stable code.
func validateStaticGate(p *Payload) Code {
	if err := p.validateStatic(); err != nil {
		return CodeOf(err)
	}
	return CodeOK
}

// validateIssuedAtGate rejects a license whose issued_at is further in the
// future than the tolerated clock skew allows. A license signed with an
// issuance timestamp beyond now+skew cannot legitimately exist yet, so it is
// refused with CodeNotYetValid (reused; no new code). It runs immediately after
// the static gate (which already guarantees issued_at is non-zero) and before
// the grant/product/device/version gates, using the trusted `now` supplied by
// the caller — it never consults the wall clock directly.
func validateIssuedAtGate(p *Payload, now time.Time, skew time.Duration) Code {
	if p.IssuedAt.After(now.Add(skew)) {
		return CodeNotYetValid
	}
	return CodeOK
}

// validateRevocationGate consults the optional revocation provider by license_id.
func validateRevocationGate(p *Payload, ctx ValidationContext) Code {
	if ctx.Revocation != nil && ctx.Revocation.IsRevoked(p.LicenseID) {
		return CodeRevoked
	}
	return CodeOK
}

// validateProductGate enforces the optional expected product_id match.
func validateProductGate(p *Payload, ctx ValidationContext) Code {
	if ctx.ProductID != "" && p.ProductID != ctx.ProductID {
		return CodeProductMismatch
	}
	return CodeOK
}

// validateNotBeforeGate rejects a license that is not yet valid, accounting for
// tolerated clock skew.
func validateNotBeforeGate(p *Payload, now time.Time, skew time.Duration) Code {
	if p.NotBefore != nil && now.Add(skew).Before(*p.NotBefore) {
		return CodeNotYetValid
	}
	return CodeOK
}

// evaluateExpiry resolves the effective status (valid/grace) and grace boundary,
// or returns CodeExpired when the license is past its hard expiry and grace.
//
// license_type governs whether expiry is even considered:
//   - Lifetime: perpetual. validateStatic already rejects a lifetime license
//     that carries expires_at, but the expiry branch is defensively skipped here
//     too so a lifetime license can never be expired.
//   - Trial / Subscription: expires_at is mandatory (enforced statically) and is
//     evaluated normally.
func evaluateExpiry(p *Payload, now time.Time, skew time.Duration) (status Status, graceUntil *time.Time, code Code) {
	status = StatusValid
	if p.LicenseType == LicenseTypeLifetime || p.ExpiresAt == nil {
		return status, nil, CodeOK
	}
	exp := *p.ExpiresAt
	if now.Add(-skew).After(exp) {
		// Past hard expiry; check grace window.
		grace := exp.Add(time.Duration(p.GracePeriodDays) * 24 * time.Hour)
		gu := grace
		graceUntil = &gu
		if p.GracePeriodDays > 0 && !now.Add(-skew).After(grace) {
			return StatusGrace, graceUntil, CodeOK
		}
		return StatusValid, graceUntil, CodeExpired
	}
	if p.GracePeriodDays > 0 {
		grace := exp.Add(time.Duration(p.GracePeriodDays) * 24 * time.Hour)
		graceUntil = &grace
	}
	return status, graceUntil, CodeOK
}

// checkVersion requires a nonempty product version whenever a constraint is
// present. Each active comparison parses both operands as semantic versions.
// A maintenance date alone does not trigger a comparison.
//
// MinVersion and MaxVersion always apply when set. After MaintenanceUntil
// plus clock skew, CoveredMaxVersion adds a ceiling. Older licenses may
// omit it, in which case MinVersion also becomes the ceiling. Without either
// field there is no extra maintenance limit. Offline verification cannot
// infer a build's release date from its version.
func checkVersion(p *Payload, version string, now time.Time, skew time.Duration) Code {
	vc := p.VersionConstraint
	hasConstraint := vc.MinVersion != "" || vc.MaxVersion != "" ||
		vc.MaintenanceUntil != nil || vc.CoveredMaxVersion != ""
	if !hasConstraint {
		return CodeOK
	}
	// Fail-closed: a declared constraint requires a running version to evaluate.
	if version == "" {
		return CodeVersionUnsupported
	}
	if code := checkVersionBounds(vc, version); code != CodeOK {
		return code
	}
	return checkMaintenanceCeiling(vc, version, now, skew)
}

// checkVersionBounds enforces the MinVersion/MaxVersion window. Any unparseable
// running or constraint-side version fails closed (CodeVersionUnsupported).
func checkVersionBounds(vc VersionConstraint, version string) Code {
	if vc.MinVersion != "" {
		cmp, ok := compareVersionsStrict(version, vc.MinVersion)
		if !ok || cmp < 0 {
			return CodeVersionUnsupported
		}
	}
	if vc.MaxVersion != "" {
		cmp, ok := compareVersionsStrict(version, vc.MaxVersion)
		if !ok || cmp > 0 {
			return CodeVersionUnsupported
		}
	}
	return CodeOK
}

// checkMaintenanceCeiling applies the maintenance-window ceiling once the
// MaintenanceUntil deadline has lapsed (accounting for skew). It prefers the
// explicit CoveredMaxVersion ceiling and falls back to MinVersion as the legacy
// maintained baseline; with neither set the gate is a no-op.
func checkMaintenanceCeiling(vc VersionConstraint, version string, now time.Time, skew time.Duration) Code {
	if vc.MaintenanceUntil == nil || !now.Add(-skew).After(*vc.MaintenanceUntil) {
		return CodeOK
	}
	if vc.CoveredMaxVersion != "" {
		// Explicit ceiling: builds newer than the covered maximum are not
		// covered once maintenance has lapsed.
		cmp, ok := compareVersionsStrict(version, vc.CoveredMaxVersion)
		if !ok || cmp > 0 {
			return CodeVersionUnsupported
		}
		return CodeOK
	}
	if vc.MinVersion != "" {
		// Compatibility path for licenses issued before CoveredMaxVersion
		// existed: use MinVersion as the maintained baseline. Builds newer than
		// the baseline are uncovered after maintenance lapses.
		cmp, ok := compareVersionsStrict(version, vc.MinVersion)
		if !ok || cmp > 0 {
			return CodeVersionUnsupported
		}
	}
	// If neither CoveredMaxVersion nor MinVersion is set, there is no baseline
	// to compare against, so the maintenance gate is skipped rather than
	// rejecting an otherwise valid license.
	return CodeOK
}

// checkDevice validates the device binding using constant-time comparison.
func checkDevice(p *Payload, fingerprint string) Code {
	switch p.DeviceBinding.Mode {
	case DeviceModeNone:
		return CodeOK
	case DeviceModeSingle, DeviceModeMulti:
		if fingerprint == "" {
			return CodeDeviceMismatch
		}
		for _, id := range p.DeviceBinding.DeviceIDs {
			if constantTimeEqualString(id, fingerprint) {
				return CodeOK
			}
		}
		return CodeDeviceMismatch
	default:
		return CodeInvalidEnum
	}
}

// constantTimeEqualString compares two strings without early exit on length or
// content, mitigating timing side-channels on sensitive identifiers.
func constantTimeEqualString(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
