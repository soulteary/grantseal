package main

import (
	"flag"
	"io"
	"strings"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

// Device-side acceptance is read-only. It takes no private key, issuer
// approval file or output path and never derives trust from either license.
func cmdCheckMigration(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("migrate-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	oldPath := fs.String("old", "", "original v2 license (required)")
	newPath := fs.String("new", "", "replacement v3 license (required)")
	var keys pubkeyFlags
	fs.Var(&keys, "pubkey", "trusted keyID=path, repeat for old and new public keys")
	keyring := fs.String("keyring", "", "trusted public keyring with issuance windows and revocations")
	rev := fs.String("revocation", "", "signed target revocation list (required)")
	revRing := fs.String("revocation-keyring", "", "separate list verification keyring (defaults to -keyring and -pubkey)")
	pins := listFlags(fs)
	mode := policyFlag(fs)
	var ctx license.ValidationContext
	fs.StringVar(&ctx.ProductID, "product", "", "expected product ID (required)")
	fs.StringVar(&ctx.ProductVersion, "version", "", "running product version (required for version-constrained licenses)")
	fs.StringVar(&ctx.DeviceFingerprint, "device", "", "actual device fingerprint (required for device-bound licenses)")
	asJSON := fs.Bool("json", false, "print a machine-readable acceptance report")
	fail := func(err error) error { return commandError(stdout, *asJSON, err) }
	if err := parseFlags(fs, args); err != nil {
		return fail(err)
	}
	if fs.NArg() != 0 || *oldPath == "" || *newPath == "" || strings.TrimSpace(ctx.ProductID) == "" {
		return fail(usageErrorf("migrate-check: expected -old, -new and -product"))
	}
	rp, err := pins.policy(*rev)
	if err != nil {
		return fail(err)
	}
	policy, err := parsePolicy(*mode)
	if err != nil {
		return fail(err)
	}
	if policy.Mode != license.RequirePostQuantum && policy.Mode != license.RequireHybrid {
		return fail(&usageError{msg: "migrate-check requires a strict target policy", err: license.ErrSignaturePolicy})
	}
	ring, err := buildVerifyKeyRing(keys.values, *keyring, "")
	if err != nil {
		return fail(err)
	}
	old, err := readFileBounded(*oldPath, "original license", license.MaxLicenseFileSize)
	if err != nil {
		return fail(err)
	}
	next, err := readFileBounded(*newPath, "replacement license", license.MaxLicenseFileSize)
	if err != nil {
		return fail(err)
	}
	if pins.statePath != "" {
		lock, err := pins.lock()
		if err != nil {
			return fail(err)
		}
		defer func() { _ = lock.Close() }()
	}
	ctx.Revocation, err = pins.load(ring, *revRing, *rev, policy, rp)
	if err != nil {
		return fail(err)
	}
	m := license.NewManager(ring, license.WithSignaturePolicy(policy), license.WithRequiredRevocation(pins.id, pins.min))
	report, err := m.CheckMigration(old, next, ctx)
	if err != nil {
		return fail(err)
	}
	if *asJSON {
		return writeJSON(stdout, struct {
			Status string       `json:"status"`
			Code   license.Code `json:"code"`
			license.MigrationReport
		}{"ready", license.CodeOK, report})
	}
	return writeLine(stdout, "Migration checks passed. Run verify before granting access.")
}
