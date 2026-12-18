package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/soulteary/grantseal/v2/internal/issuer"
	"github.com/soulteary/grantseal/v2/pkg/fingerprint"
	"github.com/soulteary/grantseal/v2/pkg/license"
)

func cmdRequest(args []string, stdout, stderr io.Writer) error {
	return runRequest(args, stdout, stderr, fingerprint.NewDeviceRequest)
}

// Inject collection so the file workflow can be tested on hosts without a
// hardware identifier.
func runRequest(args []string, stdout, stderr io.Writer, collect func(string, string) (fingerprint.DeviceRequest, error)) error {
	fs := flag.NewFlagSet("request", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print unsigned request JSON, or a summary with -out")
	product := fs.String("product", "", "product_id of the requested license (required)")
	ns := fs.String("namespace", "", "fingerprint namespace (default: product_id)")
	out := fs.String("out", "", "unsigned device request JSON file (default stdout)")
	force := fs.Bool("force", false, "overwrite an existing request file")
	if err := parseFlags(fs, args); err != nil {
		return commandError(stdout, *asJSON, err)
	}
	if *product == "" || fs.NArg() != 0 {
		return commandError(stdout, *asJSON, usageErrorf("request: expected -product and no positional arguments"))
	}
	req, err := collect(*product, *ns)
	if errors.Is(err, fingerprint.ErrInsufficientInfo) {
		return commandError(stdout, *asJSON, fmt.Errorf("request: %w", err))
	}
	if err != nil {
		return commandError(stdout, *asJSON, &usageError{msg: "request", err: err})
	}
	data, err := marshalIndentEnvelope(req)
	if err != nil {
		return commandError(stdout, *asJSON, err)
	}
	if len(data)+1 > license.MaxLicenseFileSize {
		return commandError(stdout, *asJSON, usageErrorf("request: device request too large"))
	}
	if *out == "" {
		return writeLine(stdout, string(data))
	}
	if err := writeFileNoClobber(*out, data, 0o600, *force); err != nil {
		return commandError(stdout, *asJSON, err)
	}
	if *asJSON {
		return writeJSON(stdout, map[string]any{"status": "unsigned", "out": *out, "product_id": req.ProductID})
	}
	return nil
}

// bindDeviceRequest imports only the fingerprint. All entitlements and license
// identifiers come from the issuer's config, never from the device.
func bindDeviceRequest(req *issuer.IssueRequest, path string) error {
	if path == "" {
		return nil
	}
	binding := req.DeviceBinding
	if (binding.Mode != "" && binding.Mode != license.DeviceModeNone) || len(binding.DeviceIDs) != 0 {
		return usageErrorf("request: cannot replace a configured device binding")
	}
	data, err := readFileBounded(path, "device request", license.MaxLicenseFileSize)
	if err != nil {
		return err
	}
	var device fingerprint.DeviceRequest
	if err := license.DecodeStrictJSON(data, &device, license.MaxLicenseFileSize); err != nil {
		return &usageError{msg: "request: parse device request", err: err}
	}
	if err := device.Validate(); err != nil {
		return &usageError{msg: "request: invalid device request", err: err}
	}
	if device.ProductID != req.ProductID {
		return usageErrorf("request: product_id does not match issue config")
	}
	req.DeviceBinding = license.DeviceBinding{
		Mode:      license.DeviceModeSingle,
		DeviceIDs: []string{device.Fingerprint},
	}
	return nil
}
