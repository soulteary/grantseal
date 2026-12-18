package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"io/fs"
	"time"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

// Buffer each response before the first write, including the final newline.
// Diagnostics stay on stderr. Existing plain-text output is unchanged.
func writeJSON(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeLine(w, string(data))
}

func commandError(w io.Writer, asJSON bool, err error) error {
	if asJSON {
		return writeCLIError(w, err)
	}
	return err
}

// writeCLIError preserves typed errors and their exit codes. Never put config
// data, filenames or human-readable error strings into machine-readable codes.
func writeCLIError(w io.Writer, err error) error {
	if errors.Is(err, flag.ErrHelp) {
		return err
	}
	code := string(license.CodeOf(err))
	if code == "" {
		var usageErr *usageError
		switch {
		case errors.As(err, &usageErr):
			code = "CLI_USAGE"
		case errors.Is(err, fs.ErrNotExist):
			code = string(license.CodeFileNotFound)
		default:
			code = "CLI_ERROR"
		}
	}
	if werr := writeJSON(w, map[string]string{"status": "invalid", "code": code}); werr != nil {
		return werr
	}
	return err
}

// Only validated licenses have displayable entitlements. In particular, an
// invalid result must not be reported as perpetual just because expiry is nil.
type verifyResponse struct {
	ProtocolVersion int                 `json:"protocol_version,omitempty"`
	Algorithm       license.Algorithm   `json:"algorithm,omitempty"`
	Status          license.Status      `json:"status"`
	Code            license.Code        `json:"code"`
	LicenseID       string              `json:"license_id,omitempty"`
	ProductID       string              `json:"product_id,omitempty"`
	KeyID           string              `json:"key_id,omitempty"`
	Edition         license.Edition     `json:"edition,omitempty"`
	LicenseType     license.LicenseType `json:"license_type,omitempty"`
	ExpiresAt       *time.Time          `json:"expires_at,omitempty"`
	GraceUntil      *time.Time          `json:"grace_until,omitempty"`
	RemainingDays   *int                `json:"remaining_days,omitempty"`
	Features        []string            `json:"features,omitempty"`
	Limits          map[string]int64    `json:"limits,omitempty"`
}

func printResultJSON(w io.Writer, r license.ValidationResult, info license.Metadata) error {
	resp := verifyResponse{Status: r.Status(), Code: r.Code()}
	if r.Valid() {
		resp.ProtocolVersion, resp.Algorithm = info.ProtocolVersion, info.Algorithm
		days := r.GetRemainingDays()
		resp.LicenseID, resp.ProductID, resp.KeyID = r.LicenseID(), r.ProductID(), r.KeyID()
		resp.Edition, resp.LicenseType = r.Edition(), r.LicenseType()
		resp.ExpiresAt, resp.GraceUntil, resp.RemainingDays = r.ExpiresAt(), r.GraceUntil(), &days
		resp.Features, resp.Limits = r.Features(), r.Limits()
	}
	return writeJSON(w, resp)
}

func writeSignedSummary(w io.Writer, status, path, keyID string, alg license.Algorithm) error {
	return writeJSON(w, map[string]any{
		"status": status, "code": license.CodeOK, "out": path,
		"key_id": keyID, "algorithm": alg,
	})
}
