package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

// Never let a second flag silently override a trusted selection.
func algorithmFlag(fs *flag.FlagSet) *license.Algorithm {
	algorithm := license.DefaultAlgorithm
	help := "signing suite: ed25519, ml-dsa-44, ml-dsa-65 (default), ml-dsa-87 or hybrid"
	if fs.Name() == "migrate" {
		algorithm = ""
		help = "required target suite: ml-dsa-44, ml-dsa-65, ml-dsa-87 or hybrid"
	} else if fs.Name() == "renew" {
		help += ". Must match the original suite"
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

type policySelection struct {
	name string
	path string
}

// A policy file is a complete trusted selection. Never overlay a preset or
// fall back to the command default if the file cannot be loaded.
func policyFlag(fs *flag.FlagSet) *policySelection {
	selection := policySelection{name: string(license.DefaultPolicyMode)}
	selected := false
	choices := "legacy-only, legacy-compatible, require-post-quantum or require-hybrid"
	if fs.Name() == "migrate-check" {
		choices = "require-post-quantum or require-hybrid"
	}
	fs.Func("policy", "signature policy: "+choices+" (default "+selection.name+")", func(value string) error {
		if selected {
			return usageErrorf("choose only one -policy or -policy-file")
		}
		selected = true
		selection.name = value
		return nil
	})
	fs.Func("policy-file", "path to a trusted signature policy JSON file (exclusive with -policy)", func(value string) error {
		if selected {
			return usageErrorf("choose only one -policy or -policy-file")
		}
		if strings.TrimSpace(value) == "" {
			return usageErrorf("empty -policy-file")
		}
		selected = true
		selection.path = value
		return nil
	})
	return &selection
}

func parsePolicy(selection policySelection) (license.SignaturePolicy, error) {
	if selection.path != "" {
		data, err := readFileBounded(selection.path, "policy", license.MaxSignaturePolicySize)
		if err != nil {
			var pathErr *os.PathError
			if errors.As(err, &pathErr) {
				return license.SignaturePolicy{}, err
			}
			return license.SignaturePolicy{}, &usageError{msg: "invalid -policy-file", err: license.ErrSignaturePolicy}
		}
		policy, err := license.ParseSignaturePolicyJSON(data)
		if err != nil {
			return license.SignaturePolicy{}, &usageError{msg: "invalid -policy-file", err: err}
		}
		return policy, nil
	}
	policy, err := license.ParsePolicy(selection.name)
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
		return writeJSON(stdout, map[string]any{
			"algorithms":        algorithms,
			"default_algorithm": license.DefaultAlgorithm,
			"default_policy":    license.DefaultPolicyMode,
		})
	}
	var out strings.Builder
	fmt.Fprintf(&out, "Defaults: %s signing, %s verification\n", license.DefaultAlgorithm, license.DefaultPolicyMode)
	out.WriteString("FLAG        PROTOCOL  PUBLIC  SEED  SIGNATURE  AVAILABLE  WIRE ALGORITHM\n")
	for _, a := range algorithms {
		fmt.Fprintf(&out, "%-11s v%-8d %6d %5d %10d  %-9t  %s\n", a.Name, a.ProtocolVersion, a.PublicKeySize, a.PrivateKeySize, a.SignatureSize, a.Available, a.Algorithm)
	}
	return writeString(stdout, out.String())
}
