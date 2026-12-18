package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

func TestPublicBench(t *testing.T) {
	dir := filepath.Join("..", "..", "pkg", "license", "testdata", "v3")
	var buf bytes.Buffer
	if err := run([]string{"-vectors", dir, "-device", "CI host", "-samples", "5"}, &buf, io.Discard); err != nil {
		t.Fatal(err)
	}
	var r report
	if err := json.Unmarshal(buf.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if r.Samples != 5 || r.DeviceLabel != "CI host" || r.OS != runtime.GOOS || r.Arch != runtime.GOARCH || r.GoVersion != runtime.Version() || r.Started.IsZero() || r.MaxProcs < 1 || len(r.Results) != 5 {
		t.Fatalf("incomplete report: %s", buf.String())
	}
	for i, a := range license.Algorithms() {
		got := r.Results[i]
		want := license.RequirePostQuantum
		if a.Algorithm == license.AlgorithmEd25519 {
			want = license.LegacyOnly
		} else if a.Algorithm == license.AlgorithmHybrid {
			want = license.RequireHybrid
		}
		if got.Suite != a.Name || got.Protocol != a.ProtocolVersion || got.Policy != want || got.SHA256 != fixtures[a.Name] || got.FixtureAt.IsZero() || len(got.Timings) != 4 {
			t.Fatalf("unexpected result: %+v", got)
		}
		for _, name := range []string{"verify_document", "validate", "load_revocation", "validate_revoked"} {
			s := got.Timings[name]
			ns := slices.Clone(s.Samples)
			slices.Sort(ns)
			if len(ns) != 5 || ns[0] < 0 || s.P50 != ns[2] || s.P95 != ns[4] || s.P99 != ns[4] {
				t.Fatalf("bad %s timings: %+v", name, s)
			}
		}
	}
}

func TestNoPartialReport(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{}, {"-device", "CI", "-samples", "0"}, {"-device", "CI", "-samples", "2001"}, {"-device", " "}, {"-device", strings.Repeat("x", 129)}, {"-device", "board", "extra"}, {"-device", "board", "-samples", "bad"}, {"-device", "board", "-vectors", dir},
	} {
		var buf bytes.Buffer
		if err := run(args, &buf, io.Discard); err == nil || buf.Len() != 0 {
			t.Fatalf("unexpected output for %v", args)
		}
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "pkg", "license", "testdata", "v3", "ed25519.json"))
	if err != nil {
		t.Fatal(err)
	}
	data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	path := filepath.Join(dir, "ed25519.json")
	if err := os.WriteFile(path, bytes.ReplaceAll(data, []byte("\n"), []byte("\r\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := benchmark(dir, license.Algorithms()[0], 1); err != nil {
		t.Fatal(err)
	}
	// A correctly signed license still has to match the exact suite being timed.
	a := license.Algorithms()[0]
	a.Algorithm = license.AlgorithmMLDSA65
	if _, err := benchmark(dir, a, 1); err == nil || !strings.Contains(err.Error(), "verify_document") {
		t.Fatalf("mismatched suite: %v", err)
	}
	for _, data := range [][]byte{[]byte("{}"), make([]byte, license.MaxLicenseFileSize+1)} {
		if err := os.WriteFile(filepath.Join(dir, "ml-dsa-44.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		err := run([]string{"-device", "CI", "-samples", "1", "-vectors", dir}, &buf, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "digest mismatch") || buf.Len() != 0 {
			t.Fatalf("unexpected partial report: %q %v", buf.String(), err)
		}
	}
}

func TestMeasure(t *testing.T) {
	for _, failAt := range []int{1, 2, 101, 102} {
		calls := 0
		got, ok := measure(100, func() bool { calls++; return calls != failAt })
		if calls != min(failAt, 101) || ok != (failAt == 102) || (!ok && len(got.Samples) != 0) {
			t.Fatalf("failAt=%d calls=%d ok=%v", failAt, calls, ok)
		}
		if ok {
			sorted := slices.Clone(got.Samples)
			slices.Sort(sorted)
			if got.P50 != sorted[49] || got.P95 != sorted[94] || got.P99 != sorted[98] {
				t.Fatal("wrong nearest-rank percentiles")
			}
		}
	}
}

func TestBuildMetadata(t *testing.T) {
	var r report
	r.recordBuild(&debug.BuildInfo{
		Main: debug.Module{Version: "v2.0.0-rc.1"},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "fixture-revision"},
			{Key: "vcs.modified", Value: "false"},
		},
	})
	if r.Version != "v2.0.0-rc.1" || r.Revision != "fixture-revision" || r.Modified != "false" {
		t.Fatalf("missing build evidence: %+v", r)
	}
}

func TestMalformedFixtures(t *testing.T) {
	for _, data := range []string{"{", `{"key_id":"bad","public_key":"bad"}`} {
		if _, err := runFixture([]byte(data), license.Algorithms()[0], 1); err == nil {
			t.Fatal("accepted malformed fixture or key")
		}
	}
}
