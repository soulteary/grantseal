package license

import "time"

// Config supplies trusted application settings for a single-key VerifyFile call.
// ProductID, KeyID and PublicKey are required.
type Config struct {
	ProductID         string               // Expected product_id.
	Version           string               // Running version, required for version-constrained licenses.
	KeyID             string               // ID of the trusted issuer key.
	PublicKey         string               // Padded Base64URL Ed25519 public key, not a file path.
	DeviceFingerprint string               // Required for device-bound licenses.
	Revocation        RevocationProvider   // Optional revocation source.
	EditionFeatures   map[Edition][]string // Optional overrides, as described by WithEditionFeatures.
}

// VerifyFile loads a license and applies the same checks as Manager.LoadAndValidate
// with the system clock. For repeated checks, key rotation, a custom clock or
// persistent rollback state, construct a Manager directly.
func VerifyFile(path string, cfg Config) (ValidationResult, error) {
	ring := NewKeyRing()
	if err := ring.AddPublicKeyBase64(cfg.KeyID, cfg.PublicKey); err != nil {
		return invalidResult(CodeOf(err), time.Now().UTC()), err
	}
	mgr := NewManager(ring, WithEditionFeatures(cfg.EditionFeatures))
	return mgr.LoadAndValidate(path, ValidationContext{
		ProductID:         cfg.ProductID,
		ProductVersion:    cfg.Version,
		DeviceFingerprint: cfg.DeviceFingerprint,
		Revocation:        cfg.Revocation,
	})
}
