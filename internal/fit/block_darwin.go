package fit

import "syscall"

func blockSize(st *syscall.Statfs_t) uint64 {
	// Darwin reports filesystem blocks in units of Bsize.
	return uint64(st.Bsize)
}
