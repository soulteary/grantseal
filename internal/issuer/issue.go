package issuer

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

// IssueRequest describes the license to issue. It mirrors the fields an issuer
// controls; ids/serials are generated with crypto/rand if omitted.
type IssueRequest struct {
	LicenseID         string
	SerialNumber      string
	ProductID         string
	CustomerID        string
	CustomerName      string
	Edition           license.Edition
	LicenseType       license.LicenseType
	IssuedAt          *time.Time
	NotBefore         *time.Time
	ExpiresAt         *time.Time
	GracePeriodDays   int
	Features          []string
	Limits            map[string]int64
	DeviceBinding     license.DeviceBinding
	VersionConstraint license.VersionConstraint
	Metadata          map[string]string
}

// BuildPayload assembles a Payload, generating a cryptographically random
// license_id and serial_number when omitted. The signer sets the key ID
// and checks the resulting claims before signing.
func BuildPayload(req IssueRequest) (*license.Payload, error) {
	issuedAt := time.Now().UTC()
	if req.IssuedAt != nil {
		issuedAt = req.IssuedAt.UTC()
	}
	licenseID := req.LicenseID
	if licenseID == "" {
		id, err := randomID(16)
		if err != nil {
			return nil, err
		}
		licenseID = "lic_" + id
	}
	serial := req.SerialNumber
	if serial == "" {
		s, err := randomSerial()
		if err != nil {
			return nil, err
		}
		serial = s
	}

	p := &license.Payload{
		SchemaVersion:     license.LicenseSchemaVersion,
		LicenseID:         licenseID,
		SerialNumber:      serial,
		ProductID:         req.ProductID,
		CustomerID:        req.CustomerID,
		CustomerName:      req.CustomerName,
		Edition:           req.Edition,
		LicenseType:       req.LicenseType,
		IssuedAt:          issuedAt,
		NotBefore:         utcPtr(req.NotBefore),
		ExpiresAt:         utcPtr(req.ExpiresAt),
		GracePeriodDays:   req.GracePeriodDays,
		Features:          req.Features,
		Limits:            req.Limits,
		DeviceBinding:     req.DeviceBinding,
		VersionConstraint: req.VersionConstraint,
		Metadata:          req.Metadata,
	}
	if p.DeviceBinding.Mode == "" {
		p.DeviceBinding.Mode = license.DeviceModeNone
	}
	// Full validation follows once the signer has set the key ID.
	return p, nil
}

// ValidateForIssue checks a populated payload before issuing or renewing it.
// Issuance checks version bounds without changing how existing files are read.
func ValidateForIssue(p *license.Payload) error {
	if err := license.ValidatePayloadStatic(p); err != nil {
		return err
	}
	_, err := p.VersionConstraint.CheckForIssue()
	return err
}

// Issue builds and signs a protocol v2 license using the Ed25519 signer.
func Issue(s *Signer, req IssueRequest) (*license.Envelope, error) {
	if s == nil {
		return nil, fmt.Errorf("issuer: nil signer")
	}
	p, err := BuildPayload(req)
	if err != nil {
		return nil, err
	}
	return s.SignPayload(p)
}

func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

// randRead is the source of cryptographic randomness for id/serial generation.
// It defaults to crypto/rand.Read; tests override it to drive the rand-failure
// error arms.
var randRead = rand.Read

// randomID returns a hex-encoded cryptographically random id of n bytes.
func randomID(n int) (string, error) {
	b := make([]byte, n)
	if _, err := randRead(b); err != nil {
		return "", fmt.Errorf("issuer: random id: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// randomSerial returns five hyphen-separated groups of four characters.
func randomSerial() (string, error) {
	b := make([]byte, 10)
	if _, err := randRead(b); err != nil {
		return "", fmt.Errorf("issuer: random serial: %w", err)
	}
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // no ambiguous chars
	out := make([]byte, 0, 19)
	for i, v := range b {
		if i > 0 && i%2 == 0 {
			out = append(out, '-')
		}
		out = append(out, alphabet[int(v)%len(alphabet)])
		out = append(out, alphabet[int(v>>3)%len(alphabet)])
	}
	return string(out), nil
}
