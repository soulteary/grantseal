package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"

	"github.com/soulteary/grantseal/v2/internal/issuer"
	"github.com/soulteary/grantseal/v2/pkg/license"
)

func cmdKeygen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	algorithm := algorithmFlag(fs)
	asJSON := fs.Bool("json", false, "print the public key and file paths as JSON")
	keyID := fs.String("key-id", "", "key identifier (required)")
	outDir := fs.String("out-dir", "./keys", "output directory for key files")
	force := fs.Bool("force", false, "allow replacement of existing private and public key files")
	if err := parseFlags(fs, args); err != nil {
		return commandError(stdout, *asJSON, err)
	}
	if *keyID == "" || fs.NArg() != 0 {
		return commandError(stdout, *asJSON, usageErrorf("keygen: expected -key-id and no positional arguments"))
	}
	privPath, pubPath, err := issuer.GenerateKeyFiles(*algorithm, *keyID, *outDir, *force)
	if err != nil {
		return commandError(stdout, *asJSON, err)
	}
	signer, err := issuer.LoadDocumentSigner(*algorithm, *keyID, privPath)
	if err != nil {
		return commandError(stdout, *asJSON, err)
	}
	if *asJSON {
		return writeJSON(stdout, map[string]any{
			"key_id": *keyID, "algorithm": *algorithm, "public_key": signer.PublicKey(),
			"private_key_path": privPath, "public_key_path": pubPath,
		})
	}
	// Never print the private key material itself; only its path. Build the
	// whole block first, then write it in one checkable call so a write failure
	// surfaces to the caller instead of being silently dropped.
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "key_id:      %s\n", *keyID)
	fmt.Fprintf(&buf, "private_key: %s (mode 0600 - keep secret, never commit)\n", privPath)
	fmt.Fprintf(&buf, "public_key:  %s\n", pubPath)
	if *algorithm == license.AlgorithmEd25519 {
		fmt.Fprintf(&buf, "public_b64:  %s\n", signer.PublicKey())
	} else {
		fmt.Fprintf(&buf, "algorithm:   %s\npublic_text: %s\n", *algorithm, signer.PublicKey())
	}
	return writeString(stdout, buf.String())
}
