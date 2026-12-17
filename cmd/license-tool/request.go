package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/soulteary/grantseal/internal/issuer"
	"github.com/soulteary/grantseal/pkg/fingerprint"
	"github.com/soulteary/grantseal/pkg/license"
)

func cmdRequest(args []string, stdout, stderr io.Writer) error {
	return runRequest(args, stdout, stderr, fingerprint.NewDeviceRequest)
}

// Inject collection so the file workflow can be tested on hosts without a
// hardware identifier.
func runRequest(args []string, stdout, stderr io.Writer, collect func(string, string) (fingerprint.DeviceRequest, error)) error {
	fs := flag.NewFlagSet("request", flag.ContinueOnError)
	fs.SetOutput(stderr)
	product := fs.String("product", "", "product_id of the requested license (required)")
	ns := fs.String("namespace", "", "fingerprint namespace (default: product_id)")
	out := fs.String("out", "", "unsigned device request JSON file (default stdout)")
	force := fs.Bool("force", false, "overwrite an existing request file")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *product == "" || fs.NArg() != 0 {
		return usageErrorf("request: expected -product and no positional arguments")
	}
	req, err := collect(*product, *ns)
	if errors.Is(err, fingerprint.ErrInsufficientInfo) {
		return fmt.Errorf("request: %w", err)
	}
	if err != nil {
		return &usageError{msg: "request", err: err}
	}
	data, err := marshalIndentEnvelope(req)
	if err != nil {
		return err
	}
	if len(data)+1 > license.MaxLicenseFileSize {
		return usageErrorf("request: device request too large")
	}
	if *out == "" {
		return writeLine(stdout, string(data))
	}
	return writeFileNoClobber(*out, data, 0o600, *force)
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
