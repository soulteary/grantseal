package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

func timeNow() time.Time { return time.Now().UTC() }

// writeString writes s to w in a single call and returns any write error so the
// caller command can propagate it (and run() can map it to a non-zero exit).
// PRIMARY business stdout output goes through here (usually after building the
// full multi-line output in a bytes.Buffer) so a broken pipe, full disk, or a
// failing writer makes the command fail rather than silently succeed. w.Write
// is allowed to short-write; we treat any error OR a short write as a failure.
func writeString(w io.Writer, s string) error {
	n, err := io.WriteString(w, s)
	if err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	if n < len(s) {
		return fmt.Errorf("write output: short write (%d of %d bytes)", n, len(s))
	}
	return nil
}

// writeLine writes s followed by a newline as a single checkable write. It is a
// thin convenience over writeString for the common "one line of stdout" case.
func writeLine(w io.Writer, s string) error {
	return writeString(w, s+"\n")
}

// fprintf writes a formatted diagnostic to w on a best-effort basis. It is used
// ONLY for stderr diagnostics (usage text, error messages, progress notes),
// where the process is already emitting its final message and a write error is
// not actionable. Business stdout must never go through here — it uses
// writeString/writeLine so the write error can surface to the caller.
func fprintf(w io.Writer, format string, args ...any) { _, _ = fmt.Fprintf(w, format, args...) }

// usageError marks an error as a command-usage problem (missing/invalid flags,
// unknown flags, bad enum/duration/RFC3339 input) so run maps it to exit code 2,
// distinct from runtime failures (exit 1). It optionally wraps an underlying
// error (e.g. the flag package's parse error) so errors.Is/As keep working.
type usageError struct {
	msg string
	err error
}

func (e *usageError) Error() string {
	if e.err != nil {
		if e.msg == "" {
			return e.err.Error()
		}
		return e.msg + ": " + e.err.Error()
	}
	return e.msg
}

func (e *usageError) Unwrap() error { return e.err }

// usageErrorf builds a usageError from a printf-style message.
func usageErrorf(format string, args ...any) *usageError {
	return &usageError{msg: fmt.Sprintf(format, args...)}
}

// parseFlags parses args into fs and normalizes the outcome for the exit-code
// contract: a request for help (flag.ErrHelp) is passed through unchanged so
// run can treat it as success (exit 0); any other parse failure is wrapped as a
// *usageError so run maps it to a usage exit (exit 2). The flag set's usage/error
// text is written to fs.Output(), which callers point at the injected stderr.
func parseFlags(fs *flag.FlagSet, args []string) error {
	err := fs.Parse(args)
	if err == nil {
		return nil
	}
	if errors.Is(err, flag.ErrHelp) {
		return err
	}
	return &usageError{msg: fmt.Sprintf("%s: invalid flags", fs.Name()), err: err}
}

// writeFileNoClobber durably writes data to path.
//
// In no-force mode it creates the file with O_CREATE|O_EXCL so that an existing
// file is never clobbered and there is no time-of-check/time-of-use race: the
// kernel refuses the open if the path already exists. In force mode it writes
// to a sibling temp file, fsyncs the temp file, atomically renames it over the
// destination (never truncating the destination first), then fsyncs the parent
// directory so the rename itself is durable. Both paths fsync file contents so
// a crash cannot leave a half-written key/license on disk.
func writeFileNoClobber(path string, data []byte, perm os.FileMode, force bool) error {
	if !force {
		return writeExclusive(path, data, perm)
	}
	return writeAtomicReplace(path, data, perm)
}

// Filesystem seams: defaults are the real os.* implementations. Tests override
// these to exercise durable-write failure arms (create/rename/dir-fsync) that a
// healthy filesystem never reaches.
var (
	fsOpenFile   = os.OpenFile
	fsCreateTemp = os.CreateTemp
	fsRename     = os.Rename
	fsOpen       = os.Open
	runtimeGOOS  = runtime.GOOS
)

// writeExclusive creates path with O_CREATE|O_EXCL|O_WRONLY, writes data,
// fsyncs the file, and fsyncs the parent directory so the new entry is durable.
// It fails (without clobbering) if the path already exists.
func writeExclusive(path string, data []byte, perm os.FileMode) error {
	f, err := fsOpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("output %q already exists (use -force to overwrite)", path)
		}
		return fmt.Errorf("create output file: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("write output file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("fsync output file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close output file: %w", err)
	}
	return fsyncDir(filepath.Dir(path))
}

// writeAtomicReplace writes data to a sibling temp file, fsyncs it, renames it
// over path (atomic replace, no prior truncation of the destination), then
// fsyncs the parent directory so the rename is durable across a crash.
func writeAtomicReplace(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := fsCreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := fsRename(tmpName, path); err != nil {
		return fmt.Errorf("rename temp file: %w", err)
	}
	return fsyncDir(dir)
}

// fsyncDir fsyncs a directory so that a create/rename entry within it survives
// a crash. A failure to open or sync the directory is not fatal on platforms
// that do not support directory fsync (e.g. Windows), so those errors are
// ignored there; on POSIX the sync error is returned.
func fsyncDir(dir string) error {
	d, err := fsOpen(dir)
	if err != nil {
		if runtimeGOOS == "windows" {
			return nil
		}
		return fmt.Errorf("open dir for fsync: %w", err)
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		if runtimeGOOS == "windows" {
			return nil
		}
		return fmt.Errorf("fsync dir: %w", err)
	}
	return d.Close()
}

// readFileBounded reads at most maxSize bytes from path, refusing files whose
// size already exceeds the cap before reading their contents. It stats the file
// first to reject oversized inputs cheaply, then reads through an
// io.LimitReader(maxSize+1) so a file that grows between the stat and the read
// (or a stat that under-reports, e.g. a growing/pipe-like path) still cannot
// force us to buffer more than the cap. The label is used in error messages
// (e.g. "license", "revocation").
func readFileBounded(path, label string, maxSize int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", label, err)
	}
	defer func() { _ = f.Close() }()

	if info, serr := f.Stat(); serr == nil && info.Mode().IsRegular() && info.Size() > maxSize {
		return nil, fmt.Errorf("%s file too large (%d > %d bytes)", label, info.Size(), maxSize)
	}

	// Read one byte past the cap so we can distinguish "exactly at the cap"
	// from "over the cap" even when Stat under-reported the size.
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", label, err)
	}
	if int64(len(data)) > maxSize {
		return nil, fmt.Errorf("%s file too large (> %d bytes)", label, maxSize)
	}
	return data, nil
}

// normalizePublicKey preserves the legacy single-line Base64URL convention.
func normalizePublicKey(s string) string {
	if strings.Contains(s, ":") {
		// The v3 decoder itself accepts a single final LF or CRLF.
		return s
	}
	return strings.TrimSpace(s)
}

func readPublicKeyFile(path string) (string, error) {
	b, err := readFileBounded(path, "public key", license.MaxLicenseFileSize)
	if err != nil {
		return "", err
	}
	return normalizePublicKey(string(b)), nil
}

// marshalIndentEnvelope pretty-prints any value as JSON without HTML escaping.
func marshalIndentEnvelope(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
