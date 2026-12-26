//go:build amd64 || arm64

// Package atomicdir swaps or moves directories in one filesystem operation,
// so a reader never sees a half-written directory.
package atomicdir

import (
	"syscall"
	"unsafe"
)

const (
	atFDCWD         = ^uintptr(99) // -100, paths are relative to the working directory
	renameNoReplace = 1
	renameExchange  = 2
)

// Exchange swaps two directories in one operation on the same filesystem, so
// neither name is missing at any time.
func Exchange(a, b string) error {
	return renameat2(a, b, renameExchange)
}

// RenameNoReplace moves a to b in one operation and refuses when b exists.
func RenameNoReplace(a, b string) error {
	return renameat2(a, b, renameNoReplace)
}

func renameat2(from, to string, flags uintptr) error {
	a, err := syscall.BytePtrFromString(from)
	if err != nil {
		return err
	}
	b, err := syscall.BytePtrFromString(to)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall6(sysRenameat2, atFDCWD, uintptr(unsafe.Pointer(a)), atFDCWD, uintptr(unsafe.Pointer(b)), flags, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
