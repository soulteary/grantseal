// Command grantseal-bench times serial, in-memory verification on an offline
// device. It uses public fixtures at their recorded verification times. It
// neither changes the system clock nor checks the device's own entitlement.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

// Pin the complete inputs, including public keys and expected outcomes, so a
// partial copy or an unrelated fixture cannot yield comparable-looking results.
// Normalize checkout CRLFs to LF before hashing and timing.
var fixtures = map[string]string{
	"ed25519":   "463e9d0e34c8c23d33dde8c862b56aa26c8c071a7c252fae9f9f811ea6ecbf2f",
	"ml-dsa-44": "7a3d8c0d33ff2ae4c7ae3db565e8dd5dec3f9931982a2f54c5ecd7850182a6e1",
	"ml-dsa-65": "5a99d55edbde2da8c6c245e77432c3209a81fb8679124e391479ebd89706458b",
	"ml-dsa-87": "968d7b14c5c9cd1d095004f1d44828e7f13982b155ab9cdb9c0b8cc659dc96f8",
	"hybrid":    "e679035fd486cb355b878f94d4a1b8bddbc698ca7dff2f84ab855e162740e49d",
}

type document struct {
	Envelope json.RawMessage `json:"envelope"`
}

type fixture struct {
	KeyID      string    `json:"key_id"`
	PublicKey  string    `json:"public_key"`
	Now        time.Time `json:"verification_time"`
	ProductID  string    `json:"product_id"`
	LicenseID  string    `json:"license_id"`
	License    document  `json:"license"`
	Revocation document  `json:"revocation"`
}

type report struct {
	DeviceLabel string    `json:"device_label"`
	Started     time.Time `json:"started_utc"`
	OS          string    `json:"os"`
	Arch        string    `json:"arch"`
	GoVersion   string    `json:"go_version"`
	MaxProcs    int       `json:"gomaxprocs"`
	Version     string    `json:"module_version,omitempty"`
	Revision    string    `json:"vcs_revision,omitempty"`
	Modified    string    `json:"vcs_modified,omitempty"`
	Samples     int       `json:"samples_per_operation"`
	Results     []result  `json:"results"`
}

type result struct {
	Suite     string             `json:"suite"`
	Protocol  int                `json:"protocol_version"`
	Policy    license.PolicyMode `json:"policy"`
	SHA256    string             `json:"fixture_sha256"`
	FixtureAt time.Time          `json:"fixture_time"`
	Timings   map[string]timing  `json:"timings"`
}

type timing struct {
	Samples []int64 `json:"samples_ns"`
	P50     int64   `json:"p50_ns"`
	P95     int64   `json:"p95_ns"`
	P99     int64   `json:"p99_ns"`
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("grantseal-bench", flag.ContinueOnError)
	fs.SetOutput(stderr)
	device := fs.String("device", "", "operator-supplied device model and CPU (required, no serial numbers)")
	dir := fs.String("vectors", "pkg/license/testdata/v3", "directory with the five public JSON fixtures")
	n := fs.Int("samples", 100, "timed samples per operation after one warmup (1–2000)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || strings.TrimSpace(*device) == "" || len(*device) > 128 || *n < 1 || *n > 2000 {
		return errors.New("expected -device (1–128 bytes), -samples (1–2000) and no positional arguments")
	}
	r := report{
		DeviceLabel: *device, Started: time.Now().UTC(), OS: runtime.GOOS, Arch: runtime.GOARCH,
		GoVersion: runtime.Version(), MaxProcs: runtime.GOMAXPROCS(0), Samples: *n,
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		r.recordBuild(info)
	}
	for _, a := range license.Algorithms() {
		res, err := benchmark(*dir, a, *n)
		if err != nil {
			return fmt.Errorf("%s: %w", a.Name, err)
		}
		r.Results = append(r.Results, res)
	}
	return json.NewEncoder(stdout).Encode(r)
}

// A build from an exported source tree may have no VCS metadata. Never
// substitute the device label or a user-supplied revision in that case.
func (r *report) recordBuild(info *debug.BuildInfo) {
	r.Version = info.Main.Version
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			r.Revision = s.Value
		case "vcs.modified":
			r.Modified = s.Value
		}
	}
}

func benchmark(dir string, a license.AlgorithmInfo, n int) (result, error) {
	f, err := os.OpenInRoot(dir, a.Name+".json")
	if err != nil {
		return result{}, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, license.MaxLicenseFileSize+1))
	if err != nil {
		return result{}, err
	}
	data := bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	if len(raw) > license.MaxLicenseFileSize || fmt.Sprintf("%x", sha256.Sum256(data)) != fixtures[a.Name] {
		return result{}, errors.New("public fixture digest mismatch")
	}
	return runFixture(data, a, n)
}

func runFixture(data []byte, a license.AlgorithmInfo, n int) (result, error) {
	var v fixture
	if err := json.Unmarshal(data, &v); err != nil {
		return result{}, err
	}

	ring := license.NewKeyRing()
	if err := ring.AddEncodedKey(license.KeyEntry{KeyID: v.KeyID, Enabled: true}, v.PublicKey); err != nil {
		return result{}, err
	}
	policy := license.SignaturePolicy{Mode: license.RequirePostQuantum, AllowedAlgorithms: []license.Algorithm{a.Algorithm}}
	switch a.Algorithm {
	case license.AlgorithmEd25519:
		policy.Mode = license.LegacyOnly
	case license.AlgorithmHybrid:
		policy.Mode = license.RequireHybrid
	}
	verifier := license.NewVerifier(ring)
	mgr := license.NewManager(ring, license.WithClock(license.FixedClock{T: v.Now}), license.WithSignaturePolicy(policy))
	ctx := license.ValidationContext{ProductID: v.ProductID}
	res := result{a.Name, a.ProtocolVersion, policy.Mode, fixtures[a.Name], v.Now, make(map[string]timing)}
	var list license.RevocationProvider
	for _, op := range []struct {
		name  string
		check func() bool
	}{
		{"verify_document", func() bool {
			vr, err := verifier.VerifyDocument(v.License.Envelope, v.Now, policy)
			return err == nil && vr.KeyID == v.KeyID && vr.Payload.LicenseID == v.LicenseID
		}},
		{"validate", func() bool {
			r, err := mgr.Validate(v.License.Envelope, ctx)
			return err == nil && r.Valid() && r.Code() == license.CodeOK
		}},
		{"load_revocation", func() bool {
			var err error
			list, err = license.LoadRevocationListWithSignaturePolicy(ring, v.Revocation.Envelope, v.Now, license.RevocationPolicy{}, policy)
			return err == nil && list.IsRevoked(v.LicenseID)
		}},
		{"validate_revoked", func() bool {
			r, err := mgr.Validate(v.License.Envelope, license.ValidationContext{ProductID: v.ProductID, Revocation: list})
			return err != nil && !r.Valid() && r.Code() == license.CodeRevoked && license.CodeOf(err) == license.CodeRevoked
		}},
	} {
		samples, ok := measure(n, op.check)
		if !ok {
			return result{}, fmt.Errorf("unexpected %s result", op.name)
		}
		res.Timings[op.name] = samples
	}
	return res, nil
}

// One untimed warmup per operation. Retain sample order for outlier analysis.
// Use nearest-rank percentiles, including when the sample count is small.
func measure(n int, check func() bool) (timing, bool) {
	if !check() {
		return timing{}, false
	}
	ns := make([]int64, n)
	for i := range ns {
		start := time.Now()
		ok := check()
		ns[i] = time.Since(start).Nanoseconds()
		if !ok {
			return timing{}, false
		}
	}
	sorted := slices.Clone(ns)
	slices.Sort(sorted)
	rank := func(p int) int64 { return sorted[(p*n-1)/100] }
	return timing{ns, rank(50), rank(95), rank(99)}, true
}
