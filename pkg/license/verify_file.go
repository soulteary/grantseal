package license

import "time"

// Config supplies trusted application settings for a single-key VerifyFile call.
// ProductID, KeyID and PublicKey are required.
type Config struct {
	ProductID         string               // Expected product_id.
	Version           string               // Running version, required for version-constrained licenses.
	KeyID             string               // ID of the trusted issuer key.
	PublicKey         string               // Public key encoded by EncodePublicKey.
	DeviceFingerprint string               // Required for device-bound licenses.
	Revocation        RevocationProvider   // Optional revocation source.
	EditionFeatures   map[Edition][]string // Optional overrides, as described by WithEditionFeatures.
}

// VerifyFile requires a v3 license and applies the same checks as Manager.LoadAndValidate
// with the system clock. For repeated checks, key rotation, a custom clock or
// persistent rollback state, construct a Manager directly.
func VerifyFile(path string, cfg Config) (ValidationResult, error) {
	return VerifyFileWithPolicy(path, cfg, SignaturePolicy{Mode: DefaultPolicyMode})
}

// VerifyFileWithPolicy verifies a file under an explicit trusted policy.
// Use a tagged v3 public key or, for policies permitting legacy Ed25519,
// an untagged Base64URL public key.
func VerifyFileWithPolicy(path string, cfg Config, policy SignaturePolicy) (ValidationResult, error) {
	ring := NewKeyRing()
	err := ring.AddEncodedKey(KeyEntry{KeyID: cfg.KeyID, Enabled: true}, cfg.PublicKey)
	if err != nil {
		return invalidResult(CodeOf(err), time.Now().UTC()), err
	}
	mgr := NewManager(ring, WithSignaturePolicy(policy), WithEditionFeatures(cfg.EditionFeatures))
	return mgr.LoadAndValidate(path, ValidationContext{
		ProductID:         cfg.ProductID,
		ProductVersion:    cfg.Version,
		DeviceFingerprint: cfg.DeviceFingerprint,
		Revocation:        cfg.Revocation,
	})
}
