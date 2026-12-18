package main

import "github.com/soulteary/grantseal/v2/pkg/license"

// readVerifiedDocument authenticates one immutable snapshot of a document.
// Expired licenses must remain inspectable, comparable and renewable. Clients
// authorizing an action must use Manager.Validate instead.
func readVerifiedDocument(path, pubPath, keyID string, policy license.SignaturePolicy) (*license.VerifyResult, license.Metadata, error) {
	data, err := readFileBounded(path, "license", license.MaxLicenseFileSize)
	if err != nil {
		return nil, license.Metadata{}, err
	}
	info, err := license.DocumentInfo(data)
	if err != nil {
		return nil, license.Metadata{}, err
	}
	pub, err := readPublicKeyFile(pubPath)
	if err != nil {
		return nil, license.Metadata{}, err
	}
	if keyID == "" {
		keyID = info.KeyID
	}
	ring := license.NewKeyRing()
	if err := ring.AddEncodedKey(license.KeyEntry{KeyID: keyID, Enabled: true}, pub); err != nil {
		return nil, license.Metadata{}, err
	}
	verified, err := license.NewVerifier(ring).VerifyDocument(data, timeNow(), policy)
	if err != nil {
		return nil, license.Metadata{}, err
	}
	return verified, info, nil
}
