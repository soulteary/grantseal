package main

import (
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/soulteary/grantseal/v2/internal/issuer"
	"github.com/soulteary/grantseal/v2/pkg/license"
)

// revokeListFlags holds the parsed flags for the revoke-list subcommand.
type revokeListFlags struct {
	algorithm      *license.Algorithm
	asJSON         *bool
	keyPath, keyID *string
	ids, idsFile   *string
	listID         *string
	sequence       *uint64
	expiresAt      *string
	ttl            *time.Duration
	v1, force      *bool
	out            *string
}

func registerRevokeListFlags(fs *flag.FlagSet) *revokeListFlags {
	return &revokeListFlags{
		algorithm: algorithmFlag(fs),
		asJSON:    fs.Bool("json", false, "print the signed list, or a summary with -out"),
		keyPath:   fs.String("key", "", "path to the private key file (required)"),
		keyID:     fs.String("key-id", "", "key_id for the signature (required)"),
		ids:       fs.String("ids", "", "comma-separated license_ids to revoke"),
		idsFile:   fs.String("ids-file", "", "file with one license_id per line"),
		listID:    fs.String("list-id", "", "logical list id (required unless -v1; separate client high-water mark)"),
		sequence:  fs.Uint64("sequence", 0, "monotonically increasing publication counter (required unless -v1)"),
		expiresAt: fs.String("expires-at", "", "expiry as RFC3339 (e.g. 2026-12-31T00:00:00Z); mutually exclusive with -ttl"),
		ttl:       fs.Duration("ttl", 0, "time-to-live from now (e.g. 720h); mutually exclusive with -expires-at"),
		v1:        fs.Bool("v1", false, "emit a LEGACY v1 list (no replay resistance; clients must opt in to accept)"),
		out:       fs.String("out", "", "output revocation file path (default stdout)"),
		force:     fs.Bool("force", false, "overwrite existing output file"),
	}
}

// collectRevokedIDs gathers license_ids from the -ids CSV flag and, when set,
// the -ids-file (one per line).
func collectRevokedIDs(ids, idsFile string) ([]string, error) {
	revoked := splitCSV(ids)
	if idsFile != "" {
		data, err := readFileBounded(idsFile, "ids-file", license.MaxRevocationFileSize)
		if err != nil {
			return nil, fmt.Errorf("revoke-list: %w", err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				revoked = append(revoked, line)
			}
		}
	}
	if len(revoked) == 0 {
		return nil, &usageError{msg: "revoke-list: no license_ids provided"}
	}
	return revoked, nil
}

func cmdRevokeList(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("revoke-list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	f := registerRevokeListFlags(fs)
	if err := parseFlags(fs, args); err != nil {
		return commandError(stdout, *f.asJSON, err)
	}
	if *f.keyPath == "" || *f.keyID == "" || fs.NArg() != 0 {
		return commandError(stdout, *f.asJSON, usageErrorf("revoke-list: expected -key and -key-id"))
	}
	revoked, err := collectRevokedIDs(*f.ids, *f.idsFile)
	if err != nil {
		return commandError(stdout, *f.asJSON, err)
	}
	data, err := f.sign(revoked)
	if err != nil {
		return commandError(stdout, *f.asJSON, err)
	}
	if *f.out == "" {
		return writeLine(stdout, string(data))
	}
	if err := writeFileNoClobber(*f.out, data, 0o644, *f.force); err != nil {
		return commandError(stdout, *f.asJSON, err)
	}
	if *f.asJSON {
		return writeSignedSummary(stdout, "issued", *f.out, *f.keyID, *f.algorithm)
	}
	fprintf(stderr, "wrote revocation list -> %s (%d ids)\n", *f.out, len(revoked))
	return nil
}

func (f *revokeListFlags) sign(revoked []string) ([]byte, error) {
	if *f.v1 {
		if *f.algorithm != license.AlgorithmEd25519 {
			return nil, usageErrorf("revoke-list: -v1 requires Ed25519")
		}
		return signLegacyRevocations(*f.keyID, *f.keyPath, revoked)
	}
	if *f.listID == "" {
		return nil, usageErrorf("revoke-list: -list-id is required unless -v1")
	}
	if *f.sequence == 0 {
		return nil, usageErrorf("revoke-list: -sequence is required unless -v1")
	}
	if *f.expiresAt != "" && *f.ttl != 0 {
		return nil, usageErrorf("revoke-list: -expires-at and -ttl are mutually exclusive")
	}
	now := timeNow()
	var exp time.Time
	switch {
	case *f.expiresAt != "":
		t, err := time.Parse(time.RFC3339, *f.expiresAt)
		if err != nil {
			return nil, &usageError{msg: "revoke-list: invalid -expires-at (want RFC3339)", err: err}
		}
		exp = t.UTC()
	case *f.ttl > 0:
		exp = now.Add(*f.ttl)
	default:
		return nil, usageErrorf("revoke-list: provide -expires-at or -ttl")
	}
	signer, err := issuer.LoadDocumentSigner(*f.algorithm, *f.keyID, *f.keyPath)
	if err != nil {
		return nil, err
	}
	return signer.SignRevocations(issuer.RevocationListOptions{
		ListID:     *f.listID,
		Sequence:   *f.sequence,
		IssuedAt:   now,
		ExpiresAt:  exp,
		RevokedIDs: revoked,
	})
}

func signLegacyRevocations(id, path string, revoked []string) ([]byte, error) {
	priv, err := issuer.LoadPrivateKey(path)
	if err != nil {
		return nil, err
	}
	signer, err := issuer.NewSigner(id, priv)
	if err != nil {
		return nil, err
	}
	env, err := issuer.BuildRevocationList(signer, revoked) //nolint:staticcheck // explicit -v1 compatibility only
	if err != nil {
		return nil, err
	}
	data, err := marshalIndentEnvelope(env)
	if len(data)+1 > license.MaxRevocationFileSize {
		return nil, license.ErrFileTooLarge
	}
	return data, err
}

func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
