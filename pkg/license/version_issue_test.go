package license_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/soulteary/grantseal/v2/internal/issuer"
	"github.com/soulteary/grantseal/v2/pkg/license"
)

func TestCheckVersionsForIssue(t *testing.T) {
	end := time.Date(2030, 1, 10, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, min, max, covered string
		maintenance             *time.Time
		wantErr, wantWarn       string
	}{
		{"empty", "", "", "", nil, "", ""},
		{"invalid min", "1.2", "2.0.0", "", nil, "min_version", ""},
		{"invalid max", "", "1.0.01", "", nil, "max_version", ""},
		{"invalid ceiling", "", "", "dev", nil, "covered_max_version", ""},
		{"inverted", "3.0.0", "2.0.0", "", nil, "min_version", ""},
		{"release after pre", "2.0.0", "2.0.0-beta", "", nil, "min_version", ""},
		{"equal builds", "v1.2.3+foo", "1.2.3+bar", "1.2.3", &end, "", ""},
		{"numeric precedence", "1.2.3-alpha.9", "1.2.3-alpha.11", "1.2.3-alpha.10", &end, "", ""},
		{"empty after maintenance", "1.0.0", "", "1.0.0-rc.1", &end, "covered_max_version", ""},
		{"max still effective", "1.0.0", "2.0.0", "2.0.1", &end, "", "exceeds max_version"},
		{"no maintenance", "2.0.0", "", "1.0.0", nil, "", "without maintenance_until"},
		{"no ceiling", "", "", "", &end, "", "without covered_max_version"},
		{"legacy baseline", "1.0.0", "", "", &end, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vc := license.VersionConstraint{
				MinVersion: tc.min, MaxVersion: tc.max,
				CoveredMaxVersion: tc.covered, MaintenanceUntil: tc.maintenance,
			}
			warn, err := vc.CheckForIssue()
			if tc.wantErr != "" {
				if !errors.Is(err, license.ErrVersionUnsupported) || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want version error for %s", err, tc.wantErr)
				}
			} else if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if (tc.wantWarn == "") != (warn == "") || !strings.Contains(warn, tc.wantWarn) {
				t.Fatalf("warning = %q, want %q", warn, tc.wantWarn)
			}
		})
	}
}

func TestVersionPreflightOnlyAffectsIssuance(t *testing.T) {
	signer, _ := testKeyPair(t, "k1")
	req := baseRequest()
	req.VersionConstraint = license.VersionConstraint{MinVersion: "3.0.0", MaxVersion: "2.0.0"}
	p, err := issuer.BuildPayload(req)
	if err != nil {
		t.Fatal(err)
	}
	p.KeyID = signer.KeyID()
	if err := license.ValidatePayloadStatic(p); err != nil {
		t.Fatalf("legacy payload checks changed: %v", err)
	}
	if _, err := signer.SignPayload(p); !errors.Is(err, license.ErrVersionUnsupported) {
		t.Fatalf("SignPayload: %v", err)
	}
	if _, err := issuer.Issue(signer, req); !errors.Is(err, license.ErrVersionUnsupported) {
		t.Fatalf("Issue: %v", err)
	}
}
