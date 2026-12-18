//go:build !darwin && !dragonfly && !freebsd && !illumos && !linux && !netbsd && !openbsd && !windows

package main

import "os"

// Never continue without exclusion on a platform lacking a lock backend.
func openRevocationLock(string, bool) (*os.File, error) {
	return nil, os.ErrInvalid
}
