package hostinfo

import "syscall"

// Space is the capacity of the file system holding a path, in bytes.
type Space struct{ Total, Free uint64 }

// SpaceOf measures the file system that holds path. Free is what a normal
// user can still write.
func SpaceOf(path string) (Space, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return Space{}, false
	}
	bs := uint64(st.Bsize)
	return Space{Total: st.Blocks * bs, Free: st.Bavail * bs}, true
}
