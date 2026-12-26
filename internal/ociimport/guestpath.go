package ociimport

import (
	"io/fs"
	"os"
	"strings"

	"scuro/internal/guestpath"
)

func guestPath(root *os.Root, name string, access *guestAccess) (string, fs.FileInfo, error) {
	if access != nil {
		return guestpath.Resolve(root, name, access.executable)
	}
	return guestpath.Resolve(root, name, nil)
}

// Guest credentials never include supplementary groups. Host staging ownership
// must not participate in this decision.
type guestAccess struct {
	uid, gid int
	metadata map[string]Entry
	writable []string
}

func (a *guestAccess) executable(rel string, fi fs.FileInfo) bool {
	m, ok := a.metadata[rel]
	if !ok {
		m = Entry{Mode: fi.Mode()}
	}
	for _, p := range a.writable {
		if "/"+rel == p {
			m.UID, m.GID = a.uid, a.gid
			m.Mode |= 0o700
		}
	}
	bit := fs.FileMode(0o001)
	if m.UID == a.uid {
		bit = 0o100
	} else if m.GID == a.gid {
		bit = 0o010
	}
	return m.Mode&bit != 0
}
func pathInside(p, parent string) bool { return p == parent || strings.HasPrefix(p, parent+"/") }
