package main

import (
	"flag"
	"io"

	"github.com/soulteary/grantseal/v2/internal/issuer"
)

func cmdPublicKey(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("public-key", flag.ContinueOnError)
	fs.SetOutput(stderr)
	algorithm := algorithmFlag(fs)
	asJSON := fs.Bool("json", false, "print the algorithm and public key as JSON")
	keyPath := fs.String("key", "", "path to the private key file (required)")
	if err := parseFlags(fs, args); err != nil {
		return commandError(stdout, *asJSON, err)
	}
	if *keyPath == "" || fs.NArg() != 0 {
		return commandError(stdout, *asJSON, usageErrorf("public-key: expected -key and no positional arguments"))
	}
	signer, err := issuer.LoadDocumentSigner(*algorithm, "derive", *keyPath)
	if err != nil {
		return commandError(stdout, *asJSON, err)
	}
	if *asJSON {
		return writeJSON(stdout, map[string]any{"algorithm": *algorithm, "public_key": signer.PublicKey()})
	}
	return writeLine(stdout, signer.PublicKey())
}
