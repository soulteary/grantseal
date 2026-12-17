package main

import (
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/soulteary/grantseal/internal/issuer"
	"github.com/soulteary/grantseal/pkg/license"
)

func cmdRenew(args []string, _ io.Writer, stderr io.Writer) error {
	fs := flag.NewFlagSet("renew", flag.ContinueOnError)
	fs.SetOutput(stderr)
	source := fs.String("license", "", "original subscription license (required)")
	pub := fs.String("pubkey", "", "original public key file (required)")
	key := fs.String("key", "", "renewal signing key file (required)")
	keyID := fs.String("key-id", "", "renewal signing key ID (required)")
	expires := fs.String("expires-at", "", "later expiry in RFC3339 (required)")
	out := fs.String("out", "", "renewed license file (required)")
	force := fs.Bool("force", false, "overwrite an existing output file")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *source == "" || *pub == "" || *key == "" || strings.TrimSpace(*keyID) == "" || *expires == "" || *out == "" {
		return usageErrorf("renew: expected -license, -pubkey, -key, -key-id, -expires-at and -out")
	}
	exp, err := time.Parse(time.RFC3339, *expires)
	if err != nil {
		return &usageError{msg: "renew: invalid -expires-at (want RFC3339)", err: err}
	}
	original, err := readVerifiedPayload(*source, *pub, "")
	if err != nil {
		return fmt.Errorf("renew: original license: %w", err)
	}
	next, err := renewSubscription(*original, *keyID, exp.UTC(), timeNow())
	if err != nil {
		return err
	}
	signer, err := loadIssueSigner(*keyID, *key)
	if err != nil {
		return err
	}
	env, err := signer.SignPayload(next)
	if err != nil {
		return err
	}
	data, err := marshalIssuedLicense(env)
	if err != nil {
		return err
	}
	if err := writeFileNoClobber(*out, data, 0o644, *force); err != nil {
		return err
	}
	fprintf(stderr, "renewed license -> %s\n", *out)
	return nil
}

// Copy the signed payload by value. Rebuilding it as a new IssueRequest
// would generate a serial number when the original serial is empty.
func renewSubscription(p license.Payload, keyID string, expiry, now time.Time) (*license.Payload, error) {
	if err := license.ValidatePayloadStatic(&p); err != nil {
		return nil, fmt.Errorf("renew: original license: %w", err)
	}
	if p.LicenseType != license.LicenseTypeSubscription {
		return nil, usageErrorf("renew: only subscription licenses can be extended")
	}
	if p.IssuedAt.After(now) {
		return nil, usageErrorf("renew: original issuance is in the future")
	}
	if !expiry.After(now) || !expiry.After(*p.ExpiresAt) {
		return nil, usageErrorf("renew: -expires-at must be later than both now and the original expiry")
	}
	if p.NotBefore != nil && p.NotBefore.Before(now) {
		p.NotBefore = nil
	}
	p.IssuedAt, p.ExpiresAt, p.KeyID = now, &expiry, keyID
	if err := issuer.ValidateForIssue(&p); err != nil {
		return nil, &usageError{msg: "renew: invalid renewal", err: err}
	}
	return &p, nil
}
