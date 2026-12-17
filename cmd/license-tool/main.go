// Command license-tool is the issuer-side CLI for grantseal. It generates keys,
// issues and inspects licenses, verifies licenses client-side, produces device
// fingerprints, and builds signed revocation lists.
//
// Private-key handling is delegated to internal/issuer. Private keys are never printed to stdout.
package main

import (
	"errors"
	"flag"
	"io"
	"os"
)

const usage = `license-tool - grantseal offline license CLI

Usage:
  license-tool <command> [flags]

Commands:
  algorithms    List signature suites, protocols and key sizes
  keygen        Generate a signing key pair (default Ed25519)
  public-key    Print the encoded public key derived from a private key
  lint          Check issue configuration without a private key
  request       Create an offline device request
  batch         Issue licenses from a batch manifest
  renew         Extend a signed subscription
  diff          Compare two signed license documents
  migrate       Reissue an approved legacy license under a new suite
  migrate-check Check a v2 to v3 replacement on the target device
  issue         Issue and sign a license from a JSON config
  verify        Verify + policy-validate a license against a public key
  inspect       Verify signature and inspect claims (no entitlement checks)
  fingerprint   Compute this device's fingerprint / request code
  revoke-list   Build a signed revocation list
  version       Print the license-tool version

Run "license-tool <command> -h" for command-specific flags.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// Exit codes form the CLI's stable compatibility contract:
//
//	0  success, --help/-h/help, and per-command -h/-help (flag.ErrHelp)
//	2  usage errors: unknown command, flag parse failures, missing required
//	   flags, and malformed user input (duration/RFC3339/enum/bool/number)
//	1  runtime/domain errors: file I/O, key loading, signing/verification
//	   failures, and license rejections
const (
	exitOK      = 0
	exitRuntime = 1
	exitUsage   = 2
)

// run dispatches a single license-tool invocation and returns its process exit
// code. It is the single place where errors are classified into exit codes, so
// main() only needs to forward the result. Normal output is written to stdout;
// diagnostics and usage text go to stderr. Classification uses error types
// (flag.ErrHelp and *usageError) rather than matching error strings.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		fprintf(stderr, "%s", usage)
		return exitUsage
	}
	cmd := args[0]
	rest := args[1:]

	var err error
	switch cmd {
	case "algorithms":
		err = cmdAlgorithms(rest, stdout, stderr)
	case "migrate-check":
		err = cmdCheckMigration(rest, stdout, stderr)
	case "migrate":
		err = cmdMigrate(rest, stdout, stderr)
	case "keygen":
		err = cmdKeygen(rest, stdout, stderr)
	case "public-key":
		err = cmdPublicKey(rest, stdout, stderr)
	case "lint":
		err = cmdLint(rest, stdout, stderr)
	case "request":
		err = cmdRequest(rest, stdout, stderr)
	case "batch":
		err = cmdBatch(rest, stdout, stderr)
	case "renew":
		err = cmdRenew(rest, stdout, stderr)
	case "diff":
		err = cmdDiff(rest, stdout, stderr)
	case "issue":
		err = cmdIssue(rest, stdout, stderr)
	case "verify":
		err = cmdVerify(rest, stdout, stderr)
	case "inspect":
		err = cmdInspect(rest, stdout, stderr)
	case "fingerprint":
		err = cmdFingerprint(rest, stdout, stderr)
	case "revoke-list":
		err = cmdRevokeList(rest, stdout, stderr)
	case "version", "--version", "-v":
		err = cmdVersion(rest, stdout, stderr)
	case "-h", "--help", "help":
		err = writeString(stdout, usage)
	default:
		fprintf(stderr, "unknown command %q\n\n%s", cmd, usage)
		return exitUsage
	}

	return classify(err, stderr)
}

// classify maps a command's returned error to an exit code and writes any
// diagnostic to stderr. A nil error is success; flag.ErrHelp (a subcommand's
// -h/-help) is success with no extra diagnostic (the flag package already wrote
// its usage text); a *usageError is a usage failure (exit 2); anything else is a
// runtime/domain failure (exit 1).
func classify(err error, stderr io.Writer) int {
	if err == nil {
		return exitOK
	}
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	var ue *usageError
	if errors.As(err, &ue) {
		fprintf(stderr, "error: %v\n", err)
		return exitUsage
	}
	fprintf(stderr, "error: %v\n", err)
	return exitRuntime
}
