package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Replay the actual documented CLI arguments in a fresh directory. Never
// execute markdown through a shell or require Docker or hardware identifiers.
func TestDocumentedCommands(t *testing.T) {
	config, err := os.ReadFile("../../examples/issue-config.json")
	if err != nil {
		t.Fatal(err)
	}
	const quick = "keygen issue verify"
	const full = "keygen public-key issue verify inspect revoke-list version"
	for _, tc := range []struct {
		file, section, commands string
	}{
		{"README.md", "## Quick start", quick},
		{"README.zh-CN.md", "## 快速开始", quick},
		{"docs/enUS/README.md", "## CLI usage", full},
		{"docs/zhCN/README.md", "## CLI 用法", full},
		{"docs/enUS/README.md", "docker pull soulteary/grantseal:latest", quick},
		{"docs/zhCN/README.md", "docker pull soulteary/grantseal:latest", quick},
	} {
		t.Run(tc.file+"/"+tc.section, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("../..", tc.file))
			if err != nil {
				t.Fatal(err)
			}
			text := strings.ReplaceAll(string(data), "\r\n", "\n")
			_, section, ok := strings.Cut(text, tc.section)
			if !ok {
				t.Fatal("missing section")
			}
			_, code, _ := strings.Cut(section, "```bash\n")
			block, _, ok := strings.Cut(code, "```")
			if !ok {
				t.Fatal("missing fenced commands")
			}
			t.Chdir(t.TempDir())
			if err := os.Mkdir("examples", 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile("examples/issue-config.json", config, 0o600); err != nil {
				t.Fatal(err)
			}
			var commands []string
			for line := range strings.SplitSeq(strings.ReplaceAll(block, "\\\n", " "), "\n") {
				args := docCommandArgs(t, line)
				if len(args) == 0 || args[0] == "fingerprint" {
					continue
				}
				for _, arg := range args {
					if !filepath.IsLocal(arg) || strings.Contains(arg, "=") {
						t.Fatalf("unexpected argument %q", arg)
					}
				}
				commands = append(commands, args[0])
				out, diag, status := runCLI(args...)
				if status != exitOK {
					t.Fatalf("%s exited %d: %s", args[0], status, diag)
				}
				if args[0] == "keygen" && !strings.Contains(out, "grantseal-public-v3:ML-DSA-65:") {
					t.Fatal("documented commands must generate ML-DSA-65 public keys")
				}
				if args[0] == "verify" && !strings.Contains(out, "LICENSE_OK") {
					t.Fatalf("unexpected verify output: %s", out)
				}
			}
			if got := strings.Join(commands, " "); got != tc.commands {
				t.Fatalf("ran %q, expected %q", got, tc.commands)
			}
		})
	}
}

// Map Docker's /work paths back to the bind mounts in each example. An
// incorrect mount, missing argument or changed example path should fail here.
func docCommandArgs(t *testing.T, line string) []string {
	t.Helper()
	if cmd, ok := strings.CutPrefix(line, "go run ./cmd/license-tool "); ok {
		return strings.Fields(cmd)
	}
	if dirs, ok := strings.CutPrefix(line, "mkdir -p "); ok {
		for dir := range strings.FieldsSeq(dirs) {
			if !filepath.IsLocal(dir) {
				t.Fatalf("unexpected output directory %q", dir)
			}
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		return nil
	}
	if !strings.HasPrefix(line, "docker run ") {
		return nil
	}
	mounts, cmd, ok := strings.Cut(line, "soulteary/grantseal:latest ")
	if !ok {
		t.Fatal("missing expected Docker image")
	}
	args := strings.Fields(cmd)
	for i, arg := range args {
		if !strings.HasPrefix(arg, "/work/") {
			continue
		}
		for option := range strings.FieldsSeq(mounts) {
			path, ok := strings.CutPrefix(option, `"$PWD/`)
			if !ok {
				continue
			}
			host, dst, _ := strings.Cut(strings.TrimSuffix(path, `"`), ":")
			dst = strings.TrimSuffix(dst, ":ro")
			if arg == dst || strings.HasPrefix(arg, dst+"/") {
				args[i] = host + strings.TrimPrefix(arg, dst)
				break
			}
		}
	}
	return args
}
