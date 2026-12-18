//go:build darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd || windows

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestRevocationLockAcrossProcesses(t *testing.T) {
	const helper = "GRANTSEAL_TEST_LOCK_HOLDER"
	if os.Getenv(helper) == "1" {
		f, err := acquireRevocationLock("orders", true)
		if err != nil {
			t.Fatal(err)
		}
		// Signal readiness only after locking. Exit without calling Close.
		if _, err := os.Stdout.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, os.Stdin)
		runtime.KeepAlive(f)
		return
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "orders")
	if f, err := acquireRevocationLock(path, false); err == nil || f != nil {
		t.Fatal("read-only open accepted missing lock")
	}
	if _, err := os.Lstat(path + ".lock"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read-only open created a lock")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestRevocationLockAcrossProcesses$")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), helper+"=1")
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var ready [1]byte
	if _, err := io.ReadFull(output, ready[:]); err != nil || ready[0] != 1 {
		cancel()
		_ = cmd.Wait()
		t.Fatal("child did not obtain lock", err)
	}
	for _, create := range []bool{false, true} {
		if f, err := acquireRevocationLock(path, create); err == nil || f != nil {
			t.Error("acquired a lock already held by a separate process")
			_ = f.Close()
		}
	}
	_ = input.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	f, err := acquireRevocationLock(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path + ".lock")
	if err != nil || info.Size() != 0 || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Fatal("expected a persistent empty private lock", err)
	}
}

func TestRevocationLockRejectsUnexpectedFiles(t *testing.T) {
	dir := t.TempDir()
	reject := func(path string) {
		t.Helper()
		for _, create := range []bool{false, true} {
			if f, err := acquireRevocationLock(path, create); err == nil || f != nil {
				_ = f.Close()
				t.Fatal("accepted unexpected lock file")
			}
		}
	}
	path := filepath.Join(dir, "orders")
	if err := os.Mkdir(path+".lock", 0o700); err != nil {
		t.Fatal(err)
	}
	reject(path)
	path = filepath.Join(dir, "content")
	if err := os.WriteFile(path+".lock", []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	reject(path)
	if b, err := os.ReadFile(path + ".lock"); err != nil || string(b) != "data" {
		t.Fatal("lock attempt changed existing data")
	}
	target := filepath.Join(dir, "empty")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(dir, "link")
	if err := os.Symlink(target, path+".lock"); err != nil {
		if runtime.GOOS == "windows" {
			t.Log("symlink creation unavailable", err)
			return
		}
		t.Fatal(err)
	}
	reject(path)
}
