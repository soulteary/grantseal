package main

import "os"

// acquireRevocationLock serializes cooperating CLI processes on a trusted
// local filesystem. Lock a permanent empty sibling because atomic updates
// replace the checkpoint itself. Close releases the lock. Never unlink or
// replace the sidecar while clients may be running.
func acquireRevocationLock(statePath string, create bool) (*os.File, error) {
	f, err := openRevocationLock(statePath+".lock", create)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != 0 {
		_ = f.Close()
		return nil, os.ErrInvalid
	}
	return f, nil
}
