package main

import (
	"flag"
	"io"
	"strings"
	"time"

	"github.com/soulteary/grantseal/v2/internal/issuer"
	"github.com/soulteary/grantseal/v2/pkg/license"
)

// cmdLint runs the same checks as issue without reading a private key or
// producing a license. Warnings describe configurations accepted by v2.
func cmdLint(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("lint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var flags issueFlags
	flags.register(fs)
	asJSON := fs.Bool("json", false, "print the result as JSON")
	err := parseFlags(fs, args)
	var req issuer.IssueRequest
	if err == nil {
		switch {
		case flags.config == "":
			err = usageErrorf("lint: -config is required")
		case fs.NArg() != 0:
			err = usageErrorf("lint: unexpected positional argument")
		default:
			_, req, err = loadIssueRequest(flags.config, flags.override, flags.request, *flags.algorithm)
		}
	}
	if err != nil {
		return commandError(stdout, *asJSON, err)
	}
	warnings := issueWarnings(req)
	if *asJSON {
		return writeJSON(stdout, struct {
			Status   license.Status `json:"status"`
			Code     license.Code   `json:"code"`
			Warnings []string       `json:"warnings,omitempty"`
		}{license.StatusValid, license.CodeOK, warnings})
	}
	var out strings.Builder
	out.WriteString("status:      valid\ncode:        LICENSE_OK\n")
	for _, warning := range warnings {
		out.WriteString("warning:     " + warning + "\n")
	}
	return writeString(stdout, out.String())
}

func issueWarnings(req issuer.IssueRequest) []string {
	var warnings []string
	vc := req.VersionConstraint
	// loadIssueRequest already rejected invalid constraints.
	if warning, _ := vc.CheckForIssue(); warning != "" {
		warnings = append(warnings, warning)
	}
	if vc.MaintenanceUntil != nil && req.ExpiresAt != nil && !vc.MaintenanceUntil.Before(req.ExpiresAt.Add(time.Duration(req.GracePeriodDays)*24*time.Hour)) {
		warnings = append(warnings, "maintenance_until reaches or exceeds the end of the license including grace")
	}
	return warnings
}
