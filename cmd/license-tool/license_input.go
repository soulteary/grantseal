package main

import "github.com/soulteary/grantseal/pkg/license"

// readVerifiedLicense authenticates the signed bytes for issuer operations.
// Expired licenses must remain inspectable, comparable and renewable. Clients
// authorizing an action must use Manager.Validate instead.
func readVerifiedLicense(path, pubPath, keyID string) (*license.VerifyResult, error) {
	data, err := readFileBounded(path, "license", license.MaxLicenseFileSize)
	if err != nil {
		return nil, err
	}
	env, err := license.ParseEnvelope(data)
	if err != nil {
		return nil, err
	}
	pub, err := readPublicKeyFile(pubPath)
	if err != nil {
		return nil, err
	}
	if keyID == "" {
		keyID = env.KeyID
	}
	ring := license.NewKeyRing()
	if err := ring.AddPublicKeyBase64(keyID, pub); err != nil {
		return nil, err
	}
	return license.NewVerifier(ring).Verify(env, timeNow())
}

func readVerifiedPayload(path, pubPath, keyID string) (*license.Payload, error) {
	verified, err := readVerifiedLicense(path, pubPath, keyID)
	if err != nil {
		return nil, err
	}
	return verified.Payload, nil
}
