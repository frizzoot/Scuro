//go:build !linux

package hostinfo

// Space is the capacity of the file system holding a path, in bytes.
type Space struct{ Total, Free uint64 }

// SpaceOf is not available on this platform.
func SpaceOf(string) (Space, bool) { return Space{}, false }
