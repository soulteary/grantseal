package issuer

import (
	"bytes"
	"encoding/json"

	"github.com/soulteary/grantseal/v2/internal/suite"
	"github.com/soulteary/grantseal/v2/pkg/license"
)

// CheckLicenseSize performs issuance preflight without using a private key.
// KeyID and generated IDs must already be populated. Signature sizes are fixed,
// so a placeholder gives the exact final encoded size, including indentation.
func CheckLicenseSize(p *license.Payload, alg license.Algorithm) error {
	_, _, size, ok := suite.Sizes(string(alg))
	if !ok {
		return license.ErrUnsupportedAlgorithm
	}
	body, err := validatedLicense(p)
	if err != nil {
		return err
	}
	stub := make([]byte, size)
	var data []byte
	if alg == license.AlgorithmEd25519 {
		data, err = license.NewEnvelope(alg, p.KeyID, body, stub).MarshalJSONIndent()
	} else {
		data, err = license.NewV3Envelope(alg, p.KeyID, license.PurposeLicense, body, stub).MarshalJSONIndent()
	}
	_, err = checkedOutput(data, err, license.MaxLicenseFileSize)
	return err
}

func validatedLicense(p *license.Payload) ([]byte, error) {
	if err := ValidateForIssue(p); err != nil {
		return nil, err
	}
	return license.CanonicalBytes(p)
}

// SignLicense signs a copy so renewing or migrating a document does not
// mutate the authenticated original. The claims schema remains unchanged.
func (s *DocumentSigner) SignLicense(p *license.Payload) ([]byte, error) {
	if s == nil || p == nil || (s.legacy == nil && s.pq == nil) {
		return nil, license.ErrMalformed
	}
	claims := *p
	if s.legacy != nil {
		env, err := s.legacy.SignPayload(&claims)
		if err != nil {
			return nil, err
		}
		data, err := env.MarshalJSONIndent()
		return checkedOutput(data, err, license.MaxLicenseFileSize)
	}
	claims.KeyID = s.keyID
	if claims.SchemaVersion == 0 {
		claims.SchemaVersion = license.LicenseSchemaVersion
	}
	body, err := validatedLicense(&claims)
	if err != nil {
		return nil, err
	}
	return s.signV3(license.PurposeLicense, body, license.MaxLicenseFileSize)
}

// SignRevocations signs a schema 2 list under the selected suite.
// Verifiers need persistent sequence state to detect replay across restarts.
func (s *DocumentSigner) SignRevocations(opts RevocationListOptions) ([]byte, error) {
	if s == nil || (s.legacy == nil && s.pq == nil) {
		return nil, license.ErrMalformed
	}
	if len(opts.RevokedIDs) > license.MaxRevokedIDs {
		return nil, license.ErrFileTooLarge
	}
	if s.legacy != nil {
		env, err := BuildRevocationListV2(s.legacy, opts)
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		err = enc.Encode(env)
		return checkedOutput(bytes.TrimSuffix(buf.Bytes(), []byte("\n")), err, license.MaxRevocationFileSize)
	}
	body, err := revocationPayload(s.keyID, opts)
	if err != nil {
		return nil, err
	}
	return s.signV3(license.PurposeRevocation, body, license.MaxRevocationFileSize)
}

func (s *DocumentSigner) signV3(purpose string, canonical []byte, limit int) ([]byte, error) {
	input, err := license.V3SigningInput(s.algorithm, s.keyID, purpose, canonical)
	if err != nil {
		return nil, err
	}
	sig, err := s.pq.Sign(input)
	if err != nil {
		return nil, err
	}
	env := license.NewV3Envelope(s.algorithm, s.keyID, purpose, canonical, sig)
	data, err := env.MarshalJSONIndent()
	return checkedOutput(data, err, limit)
}

// Reserve room for the newline appended by CLI commands writing to stdout.
func checkedOutput(data []byte, err error, limit int) ([]byte, error) {
	if err != nil {
		return nil, err
	}
	if len(data)+1 > limit {
		return nil, license.ErrFileTooLarge
	}
	return data, nil
}
