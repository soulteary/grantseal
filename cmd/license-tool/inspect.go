package main

import (
	"encoding/json"
	"flag"
	"io"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

func cmdInspect(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	licPath := fs.String("license", "", "path to the license file (required)")
	pubPath := fs.String("pubkey", "", "path to an encoded public key file (required)")
	keyID := fs.String("key-id", "", "key_id for the public key (default: from license)")
	mode := policyFlag(fs)
	asJSON := fs.Bool("json", false, "print signature metadata and payload as JSON (neither output mode checks entitlements)")
	if err := parseFlags(fs, args); err != nil {
		return commandError(stdout, *asJSON, err)
	}
	if *licPath == "" || *pubPath == "" || fs.NArg() != 0 {
		return commandError(stdout, *asJSON, usageErrorf("inspect: expected -license and -pubkey"))
	}
	policy, err := parsePolicy(*mode)
	if err != nil {
		return commandError(stdout, *asJSON, err)
	}
	verified, info, err := readVerifiedDocument(*licPath, *pubPath, *keyID, policy)
	if err != nil {
		return commandError(stdout, *asJSON, err)
	}
	if *asJSON {
		return writeJSON(stdout, struct {
			license.Metadata
			Status              string           `json:"status"`
			EntitlementsChecked bool             `json:"entitlements_checked"`
			Code                license.Code     `json:"code"`
			Payload             *license.Payload `json:"payload"`
		}{Metadata: info, Status: "verified", EntitlementsChecked: false, Code: license.CodeOK, Payload: verified.Payload})
	}
	out, err := json.MarshalIndent(verified.Payload, "", "  ")
	if err != nil {
		return err
	}
	if err := writeLine(stdout, string(out)); err != nil {
		return err
	}
	fprintf(stderr, "note: signature verified under the selected policy. Entitlements (time, device, product, version, revocation) were not checked.\n")
	return nil
}
