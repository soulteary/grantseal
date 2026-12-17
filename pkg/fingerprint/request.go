package fingerprint

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// DeviceRequestVersion identifies the offline request format, independently
// of the fingerprint scheme and the signed license format.
const DeviceRequestVersion = 1

// DeviceRequest is unsigned input for issuer review. It carries the complete
// derived fingerprint, never the underlying hardware identifiers. Its product
// and namespace are claims, not evidence of device ownership.
type DeviceRequest struct {
	SchemaVersion    int    `json:"schema_version"`
	ProductID        string `json:"product_id"`
	ProductNamespace string `json:"product_namespace"`
	Fingerprint      string `json:"fingerprint"`
}

// NewDeviceRequest collects this device's default fingerprint once. An empty
// namespace defaults to productID. Clients must use the same namespace when
// computing the fingerprint for subsequent license validation.
func NewDeviceRequest(productID, namespace string) (DeviceRequest, error) {
	if namespace == "" {
		namespace = productID
	}
	req := DeviceRequest{
		SchemaVersion:    DeviceRequestVersion,
		ProductID:        productID,
		ProductNamespace: namespace,
	}
	if err := req.validateHeader(); err != nil {
		return DeviceRequest{}, err
	}
	fp, err := ComputeDefault(namespace)
	if err != nil {
		return DeviceRequest{}, err
	}
	req.Fingerprint = fp.Fingerprint
	return req, nil
}

func (r DeviceRequest) validateHeader() error {
	if r.SchemaVersion != DeviceRequestVersion {
		return errors.New("unsupported device request schema_version")
	}
	for _, id := range []string{r.ProductID, r.ProductNamespace} {
		if id == "" || strings.TrimSpace(id) != id || !utf8.ValidString(id) || strings.IndexFunc(id, unicode.IsControl) >= 0 {
			return errors.New("invalid device request product_id or product_namespace")
		}
	}
	return nil
}

// Validate checks the request format and requires a canonical, versioned
// fingerprint. A short support code or an opaque identifier cannot be used
// as a hardware fingerprint in an offline request.
func (r DeviceRequest) Validate() error {
	if err := r.validateHeader(); err != nil {
		return err
	}
	scheme, err := Parse(r.Fingerprint)
	if err != nil {
		return err
	}
	if scheme.IsOpaque() || !strings.HasPrefix(r.Fingerprint, fingerprintPrefix(scheme.Version)) {
		return ErrMalformedScheme
	}
	return nil
}
