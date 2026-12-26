package helper

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func mkdirOwned(dir string, uid int) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err // includes "exists": stale state is a bug to look at, not reuse
	}
	return os.Chown(dir, uid, uid)
}

// createOwned creates a new file (never follows or reuses an existing one)
// owned by uid, optionally sparse-sized.
func createOwned(p string, uid int, size int64) error {
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if size > 0 {
		if err := reserveSpace(f, size); err != nil {
			return err
		}
	}
	return f.Chown(uid, uid)
}

// reserveSpace gives an empty file its full size, and the disk space for it.
func reserveSpace(f *os.File, size int64) error {
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(int(f.Fd()), &fs); err != nil {
		return fmt.Errorf("check free disk space for %s: %w", f.Name(), err)
	}
	block := uint64(fs.Frsize)
	if block == 0 {
		block = uint64(fs.Bsize)
	}
	if block != 0 && (uint64(size)-1)/block >= fs.Bavail {
		return fmt.Errorf("reserve %d MiB for %s: %d MiB available on this filesystem: %w",
			(uint64(size)-1)/(1<<20)+1, f.Name(), fs.Bavail*block>>20, syscall.ENOSPC)
	}
	if err := f.Truncate(size); err != nil {
		return err
	}
	// Reserve the blocks up front: writes in the guest then don't pay for host
	// filesystem allocation, and a full host disk fails here, not mid-workload.
	// Filesystems without fallocate keep the sparse file.
	if err := syscall.Fallocate(int(f.Fd()), 0, 0, size); err != nil && !errors.Is(err, syscall.EOPNOTSUPP) {
		return fmt.Errorf("reserve %d bytes for %s: %w", size, f.Name(), err)
	}
	return nil
}

func vaultPath(v *vaultPlan) string {
	if v == nil {
		return ""
	}
	return v.raw
}
