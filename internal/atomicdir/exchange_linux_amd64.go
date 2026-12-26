//go:build linux && amd64

// Package atomicdir swaps or moves directories in one filesystem operation,
// so a reader never sees a half-written directory.
package atomicdir

import (
	"syscall"
	"unsafe"
)

// Exchange swaps two directories in one operation on the same filesystem.
func Exchange(a, b string) error {
	ap, err := syscall.BytePtrFromString(a)
	if err != nil {
		return err
	}
	bp, err := syscall.BytePtrFromString(b)
	if err != nil {
		return err
	}
	// renameat2(AT_FDCWD, a, AT_FDCWD, b, RENAME_EXCHANGE).
	// A directory pair is replaced in one operation; no missing-name interval.
	_, _, errno := syscall.Syscall6(316, ^uintptr(99), uintptr(unsafe.Pointer(ap)), ^uintptr(99), uintptr(unsafe.Pointer(bp)), 2, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// RenameNoReplace moves a to b in one operation and refuses when b exists.
func RenameNoReplace(a, b string) error {
	ap, err := syscall.BytePtrFromString(a)
	if err != nil {
		return err
	}
	bp, err := syscall.BytePtrFromString(b)
	if err != nil {
		return err
	}
	// renameat2(AT_FDCWD, a, AT_FDCWD, b, RENAME_NOREPLACE).
	_, _, errno := syscall.Syscall6(316, ^uintptr(99), uintptr(unsafe.Pointer(ap)), ^uintptr(99), uintptr(unsafe.Pointer(bp)), 1, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
