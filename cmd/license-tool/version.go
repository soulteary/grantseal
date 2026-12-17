package main

import (
	"flag"
	"io"
)

// version is the CLI build version. It defaults to "dev" for local builds and
// is overridden at release time via goreleaser ldflags (-X main.version=...).
var version = "dev"

func cmdVersion(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print machine-readable version information")
	if err := parseFlags(fs, args); err != nil {
		return commandError(stdout, *asJSON, err)
	}
	if *asJSON {
		return writeJSON(stdout, map[string]string{"name": "license-tool", "version": version})
	}
	return writeLine(stdout, "license-tool "+version)
}
