package main

import (
	"crypto/ed25519"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/soulteary/grantseal/internal/issuer"
	"github.com/soulteary/grantseal/pkg/license"
)

// issueConfig is the JSON schema accepted by `issue -config`. Times are RFC3339
// strings (empty = unset). It maps to issuer.IssueRequest.
type issueConfig struct {
	KeyID             string               `json:"key_id"`
	LicenseID         string               `json:"license_id,omitempty"`
	SerialNumber      string               `json:"serial_number,omitempty"`
	ProductID         string               `json:"product_id"`
	CustomerID        string               `json:"customer_id"`
	CustomerName      string               `json:"customer_name,omitempty"`
	Edition           string               `json:"edition"`
	LicenseType       string               `json:"license_type"`
	NotBefore         string               `json:"not_before,omitempty"`
	ExpiresAt         string               `json:"expires_at,omitempty"`
	GracePeriodDays   int                  `json:"grace_period_days,omitempty"`
	Features          []string             `json:"features,omitempty"`
	Limits            map[string]int64     `json:"limits,omitempty"`
	DeviceBinding     deviceBindingConfig  `json:"device_binding,omitempty"`
	VersionConstraint versionConstraintCfg `json:"version_constraint,omitempty"`
	Metadata          map[string]string    `json:"metadata,omitempty"`
}

type deviceBindingConfig struct {
	Mode      string   `json:"mode,omitempty"`
	DeviceIDs []string `json:"device_ids,omitempty"`
}

type versionConstraintCfg struct {
	MinVersion        string `json:"min_version,omitempty"`
	MaxVersion        string `json:"max_version,omitempty"`
	MaintenanceUntil  string `json:"maintenance_until,omitempty"`
	CoveredMaxVersion string `json:"covered_max_version,omitempty"`
}

func cmdIssue(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("issue", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var flags issueFlags
	flags.register(fs)
	keyPath := fs.String("key", "", "path to the private key file (required)")
	out := fs.String("out", "", "output license file path (default stdout)")
	force := fs.Bool("force", false, "overwrite existing output file")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageErrorf("issue: unexpected positional argument")
	}
	if flags.config == "" || *keyPath == "" {
		return usageErrorf("issue: -config and -key are required")
	}
	keyID, req, err := loadIssueRequest(flags.config, flags.override, flags.request)
	if err != nil {
		return err
	}
	signer, err := loadIssueSigner(keyID, *keyPath)
	if err != nil {
		return err
	}
	data, err := signIssueRequest(signer, req)
	if err != nil {
		return err
	}
	if *out == "" {
		return writeLine(stdout, string(data))
	}
	if err := writeFileNoClobber(*out, data, 0o644, *force); err != nil {
		return err
	}
	fprintf(stderr, "issued license -> %s\n", *out)
	return nil
}

type issueFlags struct {
	config, override, request string
}

func (f *issueFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.config, "config", "", "path to issue-config.json (required)")
	fs.StringVar(&f.override, "covered-max-version", "", "override version_constraint.covered_max_version (highest version still covered after maintenance lapses)")
	fs.StringVar(&f.request, "request", "", "bind to a device request file")
}

// loadIssueRequest is shared by lint, issue and batch. Check the complete
// configuration (including overrides and the device request) before key I/O.
func loadIssueRequest(configPath, override, requestPath string) (string, issuer.IssueRequest, error) {
	data, err := readFileBounded(configPath, "config", license.MaxLicenseFileSize)
	if err != nil {
		return "", issuer.IssueRequest{}, fmt.Errorf("issue: %w", err)
	}
	var cfg issueConfig
	if err := license.DecodeStrictJSON(data, &cfg, license.MaxLicenseFileSize); err != nil {
		return "", issuer.IssueRequest{}, &usageError{msg: "issue: parse config", err: err}
	}
	if override != "" {
		cfg.VersionConstraint.CoveredMaxVersion = override
	}
	req, err := cfg.toRequest()
	if err != nil {
		return "", issuer.IssueRequest{}, err
	}
	if err := bindDeviceRequest(&req, requestPath); err != nil {
		return "", issuer.IssueRequest{}, err
	}
	// Use the same UTC instant for preflight and signing. This also keeps
	// the encoded timestamp length stable across both size checks.
	issuedAt := timeNow()
	req.IssuedAt = &issuedAt
	if err := validateIssueRequest(cfg.KeyID, req); err != nil {
		return "", issuer.IssueRequest{}, err
	}
	return cfg.KeyID, req, nil
}

// validateIssueRequest checks a local copy. Fixed-width stand-ins match the
// generated IDs so lint can check the encoded file size without a key or RNG.
func validateIssueRequest(keyID string, req issuer.IssueRequest) error {
	if strings.TrimSpace(keyID) == "" {
		return usageErrorf("issue: config.key_id is required")
	}
	if strings.TrimSpace(req.ProductID) == "" {
		return &usageError{msg: "issue: config.product_id is required", err: license.ErrMalformed}
	}
	if req.LicenseID == "" {
		req.LicenseID = "lic_" + strings.Repeat("0", 32)
	}
	if req.SerialNumber == "" {
		req.SerialNumber = "AAAA-AAAA-AAAA-AAAA-AAAA"
	}
	p, err := issuer.BuildPayload(req)
	if err != nil {
		return err
	}
	p.KeyID = keyID
	if err := issuer.ValidateForIssue(p); err != nil {
		return &usageError{msg: "issue: invalid config", err: err}
	}
	canonical, err := license.CanonicalBytes(p)
	if err != nil {
		return &usageError{msg: "issue: invalid config", err: err}
	}
	preview := license.NewEnvelope(license.AlgorithmEd25519, keyID, canonical, make([]byte, ed25519.SignatureSize))
	_, err = marshalIssuedLicense(preview)
	return err
}

func loadIssueSigner(keyID, keyPath string) (*issuer.Signer, error) {
	priv, err := issuer.LoadPrivateKey(keyPath)
	if err != nil {
		return nil, err
	}
	return issuer.NewSigner(keyID, priv)
}

func signIssueRequest(signer *issuer.Signer, req issuer.IssueRequest) ([]byte, error) {
	env, err := issuer.Issue(signer, req)
	if err != nil {
		return nil, err
	}
	return marshalIssuedLicense(env)
}

func marshalIssuedLicense(env *license.Envelope) ([]byte, error) {
	data, err := env.MarshalJSONIndent()
	if err != nil {
		return nil, err
	}
	// Include the final newline when the CLI writes to stdout.
	if len(data)+1 > license.MaxLicenseFileSize {
		return nil, &usageError{msg: "issue: encoded license exceeds maximum file size", err: license.ErrFileTooLarge}
	}
	return data, nil
}

func (c issueConfig) toRequest() (issuer.IssueRequest, error) {
	nb, err := parseOptTime(c.NotBefore)
	if err != nil {
		return issuer.IssueRequest{}, &usageError{msg: "issue: not_before", err: err}
	}
	exp, err := parseOptTime(c.ExpiresAt)
	if err != nil {
		return issuer.IssueRequest{}, &usageError{msg: "issue: expires_at", err: err}
	}
	mu, err := parseOptTime(c.VersionConstraint.MaintenanceUntil)
	if err != nil {
		return issuer.IssueRequest{}, &usageError{msg: "issue: maintenance_until", err: err}
	}
	mode := license.DeviceMode(c.DeviceBinding.Mode)
	if mode == "" {
		mode = license.DeviceModeNone
	}
	return issuer.IssueRequest{
		LicenseID:       c.LicenseID,
		SerialNumber:    c.SerialNumber,
		ProductID:       c.ProductID,
		CustomerID:      c.CustomerID,
		CustomerName:    c.CustomerName,
		Edition:         license.Edition(c.Edition),
		LicenseType:     license.LicenseType(c.LicenseType),
		NotBefore:       nb,
		ExpiresAt:       exp,
		GracePeriodDays: c.GracePeriodDays,
		Features:        c.Features,
		Limits:          c.Limits,
		DeviceBinding: license.DeviceBinding{
			Mode:      mode,
			DeviceIDs: c.DeviceBinding.DeviceIDs,
		},
		VersionConstraint: license.VersionConstraint{
			MinVersion:        c.VersionConstraint.MinVersion,
			MaxVersion:        c.VersionConstraint.MaxVersion,
			MaintenanceUntil:  mu,
			CoveredMaxVersion: c.VersionConstraint.CoveredMaxVersion,
		},
		Metadata: c.Metadata,
	}, nil
}

func parseOptTime(s string) (*time.Time, error) {
	if s == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil, err
	}
	u := t.UTC()
	return &u, nil
}
