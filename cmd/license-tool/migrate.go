package main

import (
	"crypto/sha256"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/soulteary/grantseal/v2/internal/issuer"
	"github.com/soulteary/grantseal/v2/pkg/license"
)

type migrationInputs struct {
	source, pubkey, sourceID, product      string
	approval, revocation, revPubkey, revID string
	key, keyID, out                        string
	dryRun                                 bool
}

func cmdMigrate(args []string, stdout, stderr io.Writer) error {
	var m migrationInputs
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&m.source, "license", "", "original v2 license (required)")
	fs.StringVar(&m.pubkey, "pubkey", "", "trusted Ed25519 public key file (required)")
	fs.StringVar(&m.sourceID, "source-key-id", "", "trusted original key ID (required)")
	fs.StringVar(&m.product, "product", "", "expected product ID (required)")
	fs.StringVar(&m.approval, "approval", "", "independent, current issuer approval JSON from trusted business records (required)")
	fs.StringVar(&m.revocation, "revocation", "", "current signed revocation file pinned by the approval (required)")
	fs.StringVar(&m.revPubkey, "revocation-pubkey", "", "separate trusted revocation public key file (defaults to -pubkey)")
	fs.StringVar(&m.revID, "revocation-key-id", "", "trusted list signing key ID (required with -revocation-pubkey)")
	alg := algorithmFlag(fs)
	fs.StringVar(&m.keyID, "key-id", "", "new signing key ID (required)")
	fs.StringVar(&m.key, "key", "", "new signing key file (required unless -dry-run)")
	fs.StringVar(&m.out, "out", "", "new license file, must not exist (required unless -dry-run)")
	fs.BoolVar(&m.dryRun, "dry-run", false, "validate without opening the signing key or writing a license")
	asJSON := fs.Bool("json", false, "emit migration status as JSON")
	if err := parseFlags(fs, args); err != nil {
		return commandError(stdout, *asJSON, err)
	}
	if err := m.validate(fs.NArg(), *alg); err != nil {
		return commandError(stdout, *asJSON, err)
	}
	id, err := m.migrate(*alg)
	if err != nil {
		return commandError(stdout, *asJSON, fmt.Errorf("migrate: %w", err))
	}
	if *asJSON {
		return writeJSON(stdout, map[string]any{
			"status": "valid", "code": license.CodeOK, "dry_run": m.dryRun,
			"license_id": id, "key_id": m.keyID, "protocol_version": license.ProtocolV3, "algorithm": *alg,
		})
	}
	if m.dryRun {
		return writeLine(stdout, "migration checks passed (dry run)")
	}
	return writeLine(stdout, "migrated license -> "+m.out)
}

func (m migrationInputs) validate(extra int, alg license.Algorithm) error {
	if extra != 0 || m.source == "" || m.pubkey == "" || strings.TrimSpace(m.sourceID) == "" ||
		strings.TrimSpace(m.product) == "" || m.approval == "" || m.revocation == "" ||
		!license.ValidV3KeyID(m.keyID) {
		return usageErrorf("migrate: expected -license, -pubkey, -source-key-id, -product, -approval, -revocation, -algorithm and -key-id")
	}
	if !m.dryRun && (m.key == "" || m.out == "") {
		return usageErrorf("migrate: -key and -out are required unless -dry-run")
	}
	if (m.revPubkey == "") != (m.revID == "") || (m.revID != "" && strings.TrimSpace(m.revID) == "") {
		return usageErrorf("migrate: provide -revocation-pubkey and -revocation-key-id together")
	}
	if m.keyID == m.sourceID {
		return usageErrorf("migrate: choose a distinct new signing key ID")
	}
	if alg == "" || alg == license.AlgorithmEd25519 {
		return usageErrorf("migrate: expected a supported post-quantum target algorithm")
	}
	return nil
}

func (m migrationInputs) migrate(alg license.Algorithm) (string, error) {
	ring, err := migrationRing(m.sourceID, m.pubkey)
	if err != nil {
		return "", err
	}
	data, err := readFileBounded(m.source, "license", license.MaxLicenseFileSize)
	if err != nil {
		return "", err
	}
	// A v2 signature authenticates the old file. It cannot, by itself,
	// authorize issuance under a new key.
	original, err := license.NewVerifier(ring).VerifyDocument(data, timeNow(),
		license.SignaturePolicy{Mode: license.LegacyOnly})
	if err != nil {
		return "", err
	}
	if m.revPubkey != "" {
		ring, err = migrationRing(m.revID, m.revPubkey)
		if err != nil {
			return "", err
		}
	}
	if err := m.authorize(original, ring); err != nil {
		return "", err
	}

	// Preserve the signed business fields, including issued_at, an empty
	// serial, any binding and the ID used for subsequent revocation.
	next := *original.Payload
	next.KeyID = m.keyID
	if err := issuer.CheckLicenseSize(&next, alg); err != nil {
		return "", err
	}
	if m.dryRun {
		return next.LicenseID, nil
	}
	signer, err := issuer.LoadDocumentSigner(alg, m.keyID, m.key)
	if err != nil {
		return "", err
	}
	signed, err := signer.SignLicense(&next)
	if err != nil {
		return "", err
	}
	if err := writeExclusive(m.out, signed, 0o644); err != nil {
		return "", err
	}
	return next.LicenseID, nil
}

func migrationRing(id, path string) (*license.KeyRing, error) {
	key, err := readPublicKeyFile(path)
	if err != nil {
		return nil, err
	}
	ring := license.NewKeyRing()
	if err := ring.AddEncodedKey(license.KeyEntry{KeyID: id, Enabled: true}, key); err != nil {
		return nil, err
	}
	return ring, nil
}

// The approval comes from an independent, protected issuer ledger. Pinning
// the entire canonical payload covers every entitlement, not just the ID.
// Pinning the signed list as distributed prevents substituting another list
// that is still within its validity period. Neither pin is a secret.
func (m migrationInputs) authorize(v *license.VerifyResult, ring *license.KeyRing) error {
	p := v.Payload
	if err := issuer.ValidateForIssue(p); err != nil {
		return err
	}
	if p.ProductID != m.product {
		return license.ErrProductMismatch
	}
	data, err := readFileBounded(m.approval, "approval", license.MaxLicenseFileSize)
	if err != nil {
		return err
	}
	if !utf8.Valid(data) {
		return usageErrorf("migrate: approval must be valid UTF-8 JSON")
	}
	// A map requires exact case for every field, unlike struct decoding.
	var record map[string]any
	if err := license.DecodeStrictJSON(data, &record, license.MaxLicenseFileSize); err != nil {
		return &usageError{msg: "migrate: invalid approval record", err: err}
	}
	if len(record) != 4 || record["approved"] != true || record["license_id"] != p.LicenseID ||
		record["payload_sha256"] != fmt.Sprintf("%x", sha256.Sum256(v.Canonical)) {
		return &license.Error{Code: license.CodeMigrationDenied, Message: "missing or mismatched issuer approval"}
	}
	list, err := readFileBounded(m.revocation, "revocation", license.MaxRevocationFileSize)
	if err != nil {
		return err
	}
	if record["revocation_sha256"] != fmt.Sprintf("%x", sha256.Sum256(list)) {
		return license.ErrRevocationStale
	}
	now := timeNow()
	// The approval is for migration now. Do not reissue an expired license,
	// even during a grace period, or advance a scheduled activation.
	if p.IssuedAt.After(now) || (p.NotBefore != nil && p.NotBefore.After(now)) {
		return license.ErrNotYetValid
	}
	if p.ExpiresAt != nil && !now.Before(*p.ExpiresAt) {
		return license.ErrExpired
	}
	// A zero clock-skew option requests the normal client tolerance. Use
	// the smallest explicit tolerance for the issuer's clock.
	provider, err := license.LoadRevocationListWithSignaturePolicy(ring, list, now,
		license.RevocationPolicy{ClockSkew: time.Nanosecond}, license.SignaturePolicy{Mode: license.LegacyCompatible})
	if err != nil {
		return err
	}
	if provider.IsRevoked(p.LicenseID) {
		return license.ErrRevoked
	}
	return nil
}
