package fit

import "syscall"

// BlockSize is the unit of the block counts in st.
func BlockSize(st *syscall.Statfs_t) uint64 {
	if st.Frsize != 0 {
		return uint64(st.Frsize)
	}
	return uint64(st.Bsize)
}
