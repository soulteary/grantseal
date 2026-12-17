package main

import (
	"encoding/json"
	"flag"
	"io"
)

func cmdInspect(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	licPath := fs.String("license", "", "path to the license file (required)")
	pubPath := fs.String("pubkey", "", "path to a Base64URL public key file (required)")
	keyID := fs.String("key-id", "", "key_id for the public key (default: from license)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *licPath == "" || *pubPath == "" {
		return usageErrorf("inspect: -license and -pubkey are required")
	}
	payload, err := readVerifiedPayload(*licPath, *pubPath, *keyID)
	if err != nil {
		return err
	}
	out, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	if err := writeLine(stdout, string(out)); err != nil {
		return err
	}
	fprintf(stderr, "note: signature verified; policy checks (time/device/product) NOT applied\n")
	return nil
}
