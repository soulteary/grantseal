package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

// Replay the first fenced example as arguments only. No markdown is executed
// by a shell. Both languages must cover the same commands and verification.
func TestPostQuantumDocumentation(t *testing.T) {
	for _, lang := range []string{"enUS", "zhCN"} {
		for _, guide := range []string{"post-quantum", "migration"} {
			t.Run(lang+"/"+guide, func(t *testing.T) {
				data, err := os.ReadFile(filepath.Join("..", "..", "docs", lang, guide+".md"))
				if err != nil {
					t.Fatal(err)
				}
				_, rest, found := strings.Cut(strings.ReplaceAll(string(data), "\r\n", "\n"), "```bash\n")
				block, _, closed := strings.Cut(rest, "```")
				if !found || !closed {
					t.Fatal("missing fenced CLI example")
				}
				dir := t.TempDir()
				expected := "algorithms keygen lint issue revoke-list inspect verify"
				algorithm := license.AlgorithmMLDSA65
				if guide == "migration" {
					m := newMigrationCase(t)
					dir = m.dir
					copyDocFixture(t, dir, m.source, "old.lic")
					copyDocFixture(t, dir, m.pub, "old-public.key")
					if err := os.Mkdir(filepath.Join(dir, "examples"), 0o700); err != nil {
						t.Fatal(err)
					}
					copyDocFixture(t, dir, "../../examples/hybrid-policy.json", "examples/hybrid-policy.json")
					expected = "keygen migrate migrate diff revoke-list migrate-check verify verify"
					algorithm = license.AlgorithmHybrid
				} else {
					if err := os.Mkdir(filepath.Join(dir, "examples"), 0o700); err != nil {
						t.Fatal(err)
					}
					copyDocFixture(t, dir, "../../examples/issue-config.json", "examples/issue-config.json")
				}
				t.Chdir(dir)
				var commands []string
				for line := range strings.SplitSeq(strings.ReplaceAll(block, "\\\n", " "), "\n") {
					if strings.TrimSpace(line) == "" {
						continue
					}
					if !strings.HasPrefix(line, "go run ./cmd/license-tool ") {
						t.Fatalf("unexpected documentation command: %q", line)
					}
					args := docCommandArgs(t, line)
					for i, arg := range args {
						// The sample device ID contains colons, which Windows forbids in paths.
						if i > 0 && args[i-1] == "-device" && arg == "opaque:acme:device-1" {
							continue
						}
						// Only the two pinned test keys can use the keyID=path syntax.
						if i > 0 && args[i-1] == "-pubkey" && (arg == "k1=old-public.key" || arg == "next=./_keys/next-public.key") {
							continue
						}
						if !filepath.IsLocal(arg) || strings.Contains(arg, "=") {
							t.Fatalf("unexpected documentation argument %q", arg)
						}
					}
					if len(args) == 0 {
						t.Fatal("empty command")
					}
					commands = append(commands, args[0])
					if guide == "migration" && args[0] == "verify" && !supportsCheckpoints() {
						continue // Checkpoint storage fails closed on unsupported platforms.
					}
					out, diag, status := runCLI(args...)
					if status != exitOK {
						t.Fatalf("%s exited %d: %s", args[0], status, diag)
					}
					if args[0] == "verify" || args[0] == "migrate" || args[0] == "migrate-check" {
						var result struct {
							Code       license.Code           `json:"code"`
							Status     string                 `json:"status"`
							Revocation license.RevocationInfo `json:"revocation"`
							Protocol   int                    `json:"protocol_version"`
							Algorithm  license.Algorithm      `json:"algorithm"`
							DryRun     bool                   `json:"dry_run"`
						}
						if err := json.Unmarshal([]byte(out), &result); err != nil {
							t.Fatal(err)
						}
						if args[0] == "migrate-check" && (result.Status != "ready" || result.Revocation.ListID != "orders" || result.Revocation.Sequence != 4) {
							t.Fatal("missing device acceptance evidence")
						}
						if result.Code != license.CodeOK || result.Protocol != 3 || result.Algorithm != algorithm ||
							result.DryRun != (args[0] == "migrate" && len(commands) == 2) {
							t.Fatalf("%s returned unexpected status: %+v", args[0], result)
						}
					}
				}
				if got := strings.Join(commands, " "); got != expected {
					t.Fatalf("got commands %q, want %q", got, expected)
				}
			})
		}
	}
}

func copyDocFixture(t *testing.T, dir, source, name string) {
	t.Helper()
	data, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}
