package helper

import (
	"os"
	"syscall"
)

const (
	fallocKeepSize  = 0x01 // FALLOC_FL_KEEP_SIZE
	fallocPunchHole = 0x02 // FALLOC_FL_PUNCH_HOLE
)

// allocate reserves disk space for a part of a file and makes the file long
// enough for it. Without support in the file system it returns EOPNOTSUPP.
func allocate(f *os.File, at, size int64) error {
	return syscall.Fallocate(int(f.Fd()), 0, at, size)
}

// punchHole frees the disk space of the first bytes of a file. Its length stays.
func punchHole(f *os.File, size int64) error {
	return syscall.Fallocate(int(f.Fd()), fallocPunchHole|fallocKeepSize, 0, size)
}

// fileTimes are the times of the last change of the content and of the inode.
func fileTimes(st *syscall.Stat_t) (mtim, ctim int64) { return st.Mtim.Nano(), st.Ctim.Nano() }
