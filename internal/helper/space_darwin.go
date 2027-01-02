package helper

import (
	"os"
	"syscall"
)

func allocate(*os.File, int64, int64) error { return syscall.EOPNOTSUPP }

func punchHole(*os.File, int64) error { return syscall.EOPNOTSUPP }

// fileTimes are the times of the last change of the content and of the inode.
func fileTimes(st *syscall.Stat_t) (mtim, ctim int64) {
	return st.Mtimespec.Nano(), st.Ctimespec.Nano()
}
