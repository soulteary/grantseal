package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/soulteary/grantseal/pkg/license"
)

func cmdVerify(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	licPath := fs.String("license", "", "path to the license file (required)")
	var pubkeys pubkeyFlags
	fs.Var(&pubkeys, "pubkey", "public key: an encoded key file path, or keyID=path (repeatable for a multi-key ring)")
	keyringPath := fs.String("keyring", "", "path to a JSON keyring file ({\"keys\":[{key_id,public_key,...}]}); combine with or instead of -pubkey")
	revKeyringPath := fs.String("revocation-keyring", "", "optional separate JSON keyring authenticating the revocation list (defaults to the verification keys)")
	keyID := fs.String("key-id", "", "key_id for a bare -pubkey path (default: derive from license)")
	product := fs.String("product", "", "expected product_id (required; scopes validation to a product)")
	version := fs.String("version", "", "running product version (required for version-constrained licenses)")
	device := fs.String("device", "", "device fingerprint (required for device-bound licenses)")
	revPath := fs.String("revocation", "", "path to a signed revocation list (optional)")
	clockSkew := fs.Duration("clock-skew", 0, "tolerated clock skew (e.g. 2s, 5m); 0 uses the default/env value")
	pins := listFlags(fs)
	mode := policyFlag(fs, license.LegacyOnly)
	asJSON := fs.Bool("json", false, "print a machine-readable validation result")
	if err := parseFlags(fs, args); err != nil {
		return commandError(stdout, *asJSON, err)
	}
	if fs.NArg() != 0 {
		return commandError(stdout, *asJSON, usageErrorf("verify: unexpected positional argument"))
	}
	if *licPath == "" || (len(pubkeys.values) == 0 && *keyringPath == "") {
		return commandError(stdout, *asJSON, &usageError{msg: "verify: -license and at least one of -pubkey/-keyring are required"})
	}
	// Product scoping is required: an unscoped verification could authorize a
	// license issued for a different product. Missing -product is a usage error
	// (exit code 2), distinct from a validation failure (exit code 1).
	if *product == "" {
		return commandError(stdout, *asJSON, &usageError{msg: "verify: -product is required (scope validation to a product)"})
	}

	if *revKeyringPath != "" && *revPath == "" {
		return commandError(stdout, *asJSON, usageErrorf("verify: -revocation-keyring requires -revocation"))
	}
	if *clockSkew < 0 {
		return commandError(stdout, *asJSON, usageErrorf("verify: negative -clock-skew"))
	}
	rp, err := pins.policy(*revPath, false)
	if err != nil {
		return commandError(stdout, *asJSON, err)
	}
	policy, err := parsePolicy(*mode)
	if err != nil {
		return commandError(stdout, *asJSON, err)
	}
	licData, err := readFileBounded(*licPath, "license", license.MaxLicenseFileSize)
	if err != nil {
		return commandError(stdout, *asJSON, fmt.Errorf("verify: %w", err))
	}
	// This untrusted hint only selects a key. No document fields are
	// reported to the caller until the same bytes pass full validation.
	info, err := license.DocumentInfo(licData)
	if err != nil {
		return commandError(stdout, *asJSON, err)
	}
	defaultKeyID := *keyID
	if defaultKeyID == "" {
		defaultKeyID = info.KeyID
	}
	ring, err := buildVerifyKeyRing(pubkeys.values, *keyringPath, defaultKeyID)
	if err != nil {
		return commandError(stdout, *asJSON, err)
	}

	opts := []license.Option{license.WithSignaturePolicy(policy)}
	if pins.id != "" {
		opts = append(opts, license.WithRequiredRevocation(pins.id, pins.min))
	}
	if *clockSkew > 0 {
		opts = append(opts, license.WithClockSkew(*clockSkew))
	}
	mgr := license.NewManager(ring, opts...)

	ctx := license.ValidationContext{
		ProductID:         *product,
		ProductVersion:    *version,
		DeviceFingerprint: *device,
	}
	if *revPath != "" {
		revocation, err := loadVerifyRevocation(ring, *revKeyringPath, *revPath, policy, rp)
		if err != nil {
			return commandError(stdout, *asJSON, err)
		}
		ctx.Revocation = revocation
	}

	res, verr := mgr.Validate(licData, ctx)
	if *asJSON {
		err = printResultJSON(stdout, res, info)
	} else {
		err = printResult(stdout, res)
	}
	if err != nil {
		return err
	}
	if verr != nil {
		return fmt.Errorf("%s", license.CodeOf(verr))
	}
	return nil
}

func loadVerifyRevocation(ring *license.KeyRing, keyringPath, path string, policy license.SignaturePolicy, rp license.RevocationPolicy) (license.RevocationProvider, error) {
	revRing, err := verifyRevocationKeyRing(ring, keyringPath)
	if err != nil {
		return nil, err
	}
	data, err := readFileBounded(path, "revocation", license.MaxRevocationFileSize)
	if err != nil {
		return nil, fmt.Errorf("verify: %w", err)
	}
	provider, err := license.LoadRevocationListWithSignaturePolicy(revRing, data, timeNow(), rp, policy)
	if err != nil {
		return nil, fmt.Errorf("verify: load revocation: %w", err)
	}
	return provider, nil
}

// printResult renders the validation result to w as a single checkable write so
// a stdout write failure (broken pipe, full disk) surfaces to the caller
// instead of being silently dropped.
func printResult(w io.Writer, res license.ValidationResult) error {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "status:      %s\n", res.Status())
	fmt.Fprintf(&buf, "code:        %s\n", res.Code())
	if res.LicenseID() != "" {
		fmt.Fprintf(&buf, "license_id:  %s\n", res.LicenseID())
		fmt.Fprintf(&buf, "product_id:  %s\n", res.ProductID())
		fmt.Fprintf(&buf, "edition:     %s\n", res.Edition())
		fmt.Fprintf(&buf, "type:        %s\n", res.LicenseType())
		if exp := res.ExpiresAt(); exp != nil {
			fmt.Fprintf(&buf, "expires_at:  %s\n", exp.Format("2006-01-02T15:04:05Z07:00"))
		}
		if feats := res.Features(); len(feats) > 0 {
			fmt.Fprintf(&buf, "features:    %s\n", strings.Join(feats, ", "))
		}
	}
	return writeString(w, buf.String())
}
