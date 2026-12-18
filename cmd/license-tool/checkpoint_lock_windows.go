package main

import (
	"os"
	"syscall"
)

func openRevocationLock(path string, create bool) (*os.File, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	access, disposition := uint32(syscall.GENERIC_READ), uint32(syscall.OPEN_EXISTING)
	if create {
		access |= syscall.GENERIC_WRITE
		disposition = syscall.OPEN_ALWAYS
	}
	// A zero share mode denies other opens until this handle closes. Use
	// the protected parent's ACL and open reparse points without following.
	h, err := syscall.CreateFile(name, access, 0, nil, disposition, syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil || info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = syscall.CloseHandle(h)
		return nil, os.ErrInvalid
	}
	return os.NewFile(uintptr(h), path), nil
}
