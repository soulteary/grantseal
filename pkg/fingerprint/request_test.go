package fingerprint

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestNewDeviceRequest(t *testing.T) {
	withCollector(t, defaultEntryCollector(), func() {
		for _, ns := range []string{"", "custom"} {
			req, err := NewDeviceRequest("app", ns)
			if err != nil {
				t.Fatal(err)
			}
			wantNS := ns
			if wantNS == "" {
				wantNS = "app"
			}
			want, err := ComputeDefault(wantNS)
			if err != nil {
				t.Fatal(err)
			}
			if req.SchemaVersion != 1 || req.ProductID != "app" || req.ProductNamespace != wantNS || req.Fingerprint != want.Fingerprint {
				t.Fatalf("unexpected request %+v", req)
			}
			if err := req.Validate(); err != nil {
				t.Fatal(err)
			}
			data, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), "DEFAULT-ENTRY") || strings.Contains(string(data), "components") {
				t.Fatal("request included hardware details")
			}
		}
	})
	withCollector(t, fakeCollector{}, func() {
		if _, err := NewDeviceRequest("", "custom"); err == nil || errors.Is(err, ErrInsufficientInfo) {
			t.Fatalf("missing product must fail before collection: %v", err)
		}
		if _, err := NewDeviceRequest("app", ""); !errors.Is(err, ErrInsufficientInfo) {
			t.Fatalf("missing hardware: %v", err)
		}
	})
}

func TestDeviceRequestValidation(t *testing.T) {
	digest := strings.Repeat("a", 64)
	fp := "fp:v2:sha256:" + digest
	for _, req := range []DeviceRequest{
		{0, "app", "app", fp},
		{2, "app", "app", fp},
		{1, " ", "app", fp},
		{1, "app", "", fp},
		{1, "app", "app\x00name", fp},
		{1, "app", "app", "V2-ABCD"},
		{1, "app", "app", "opaque:business:123"},
		{1, "app", "app", "fp:v02:sha256:" + digest},
	} {
		if err := req.Validate(); err == nil {
			t.Errorf("accepted invalid request %+v", req)
		}
	}
}
