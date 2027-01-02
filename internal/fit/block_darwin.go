package fit

import "syscall"

// BlockSize is the unit of the block counts in st.
func BlockSize(st *syscall.Statfs_t) uint64 {
	// Darwin reports filesystem blocks in units of Bsize.
	return uint64(st.Bsize)
}
