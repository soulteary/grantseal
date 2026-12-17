package main

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/soulteary/grantseal/pkg/license"
)

// Never let a second flag silently override a trusted selection.
func algorithmFlag(fs *flag.FlagSet) *license.Algorithm {
	algorithm := license.AlgorithmEd25519
	help := "signing suite: ed25519 (default), ml-dsa-44, ml-dsa-65, ml-dsa-87 or hybrid"
	if fs.Name() == "migrate" {
		algorithm = ""
		help = "required target suite: ml-dsa-44, ml-dsa-65, ml-dsa-87 or hybrid"
	}
	selected := false
	fs.Func("algorithm", help, func(value string) error {
		if selected {
			return usageErrorf("duplicate -algorithm")
		}
		selected = true
		alg, err := license.ParseAlgorithm(value)
		if err != nil {
			return err
		}
		algorithm = alg
		return nil
	})
	return &algorithm
}

func policyFlag(fs *flag.FlagSet, defaultMode license.PolicyMode) *string {
	name := string(defaultMode)
	selected := false
	fs.Func("policy", "signature policy: legacy-only, legacy-compatible, require-post-quantum or require-hybrid (default "+name+")", func(value string) error {
		if selected {
			return usageErrorf("duplicate -policy")
		}
		selected = true
		name = value
		return nil
	})
	return &name
}

func parsePolicy(name string) (license.SignaturePolicy, error) {
	policy, err := license.ParsePolicy(name)
	if err != nil {
		return policy, &usageError{msg: "invalid -policy", err: err}
	}
	return policy, nil
}

func cmdAlgorithms(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("algorithms", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print signature suites and raw byte lengths as JSON")
	if err := parseFlags(fs, args); err != nil {
		return commandError(stdout, *asJSON, err)
	}
	if fs.NArg() != 0 {
		return commandError(stdout, *asJSON, usageErrorf("algorithms: unexpected positional argument"))
	}
	algorithms := license.Algorithms()
	if *asJSON {
		return writeJSON(stdout, map[string]any{"algorithms": algorithms})
	}
	var out strings.Builder
	out.WriteString("FLAG        PROTOCOL  PUBLIC  SEED  SIGNATURE  AVAILABLE  WIRE ALGORITHM\n")
	for _, a := range algorithms {
		fmt.Fprintf(&out, "%-11s v%-8d %6d %5d %10d  %-9t  %s\n", a.Name, a.ProtocolVersion, a.PublicKeySize, a.PrivateKeySize, a.SignatureSize, a.Available, a.Algorithm)
	}
	return writeString(stdout, out.String())
}
