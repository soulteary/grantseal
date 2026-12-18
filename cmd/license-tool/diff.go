package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"slices"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

type licenseChange struct {
	Field string          `json:"field"`
	Old   json.RawMessage `json:"old"`
	New   json.RawMessage `json:"new"`
}

func cmdDiff(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	oldPath := fs.String("old", "", "original license file (required)")
	newPath := fs.String("new", "", "new license file (required)")
	pub := fs.String("pubkey", "", "public key file for the original license (required)")
	newPub := fs.String("new-pubkey", "", "public key file for the new license (defaults to -pubkey)")
	mode := policyFlag(fs)
	jsonOut := fs.Bool("json", false, "report changes to claims, protocol version and signature algorithm as JSON")
	if err := parseFlags(fs, args); err != nil {
		return commandError(stdout, *jsonOut, err)
	}
	if fs.NArg() != 0 || *oldPath == "" || *newPath == "" || *pub == "" {
		return commandError(stdout, *jsonOut, usageErrorf("diff: expected -old, -new and -pubkey"))
	}
	if *newPub == "" {
		*newPub = *pub
	}
	policy, err := parsePolicy(*mode)
	if err != nil {
		return commandError(stdout, *jsonOut, err)
	}
	changes, err := compareLicenses(*oldPath, *newPath, *pub, *newPub, policy)
	if err != nil {
		return commandError(stdout, *jsonOut, err)
	}
	if *jsonOut {
		return writeJSON(stdout, struct {
			Changes []licenseChange `json:"changes"`
		}{changes})
	}
	if len(changes) == 0 {
		return writeLine(stdout, "No changes")
	}
	var buf bytes.Buffer
	for _, change := range changes {
		fmt.Fprintf(&buf, "%s: %s -> %s\n", change.Field, change.Old, change.New)
	}
	return writeString(stdout, buf.String())
}

func compareLicenses(oldPath, newPath, pub, newPub string, policy license.SignaturePolicy) ([]licenseChange, error) {
	old, err := verifiedFields(oldPath, pub, policy)
	if err != nil {
		return nil, fmt.Errorf("diff: old license: %w", err)
	}
	current, err := verifiedFields(newPath, newPub, policy)
	if err != nil {
		return nil, fmt.Errorf("diff: new license: %w", err)
	}
	all := maps.Clone(old)
	maps.Copy(all, current)
	changes := make([]licenseChange, 0)
	for _, field := range slices.Sorted(maps.Keys(all)) {
		before, after := old[field], current[field]
		if bytes.Equal(before, after) {
			continue
		}
		if before == nil {
			before = json.RawMessage("null")
		}
		if after == nil {
			after = json.RawMessage("null")
		}
		changes = append(changes, licenseChange{Field: field, Old: before, New: after})
	}
	return changes, nil
}

// Compare the canonical field values directly, retaining integer precision
// and the exact array order that was signed.
func verifiedFields(path, pub string, policy license.SignaturePolicy) (map[string]json.RawMessage, error) {
	v, info, err := readVerifiedDocument(path, pub, "", policy)
	if err != nil {
		return nil, err
	}
	if err := license.ValidatePayloadStatic(v.Payload); err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(v.Canonical, &fields); err != nil {
		return nil, err
	}
	// Compare protocol and suite separately from the shared schema 2 claims.
	fields["protocol_version"] = json.RawMessage(fmt.Sprintf("%d", info.ProtocolVersion))
	fields["algorithm"] = json.RawMessage(fmt.Sprintf("%q", info.Algorithm))
	return fields, nil
}
