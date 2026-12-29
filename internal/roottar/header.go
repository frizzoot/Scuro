package roottar

import (
	"archive/tar"
	"time"
)

// MountPoints returns the directories that the guest agent needs at boot.
func MountPoints() []string {
	return []string{"proc", "sys", "dev", "run", "tmp", "scratch", "vault", "models", "data"}
}

// WriteHeader applies the same control file ownership and stable PAX metadata
// to finalized OCI trees and validated builder output. Callers supply only
// guest IDs and modes. Never copy extended attributes from an input archive.
func WriteHeader(w *tar.Writer, h *tar.Header) error {
	switch h.Name {
	case "etc/scuro":
		h.Uid, h.Gid, h.Mode = 0, 0, 0o700
	case "usr/lib/scuro", agentPath:
		h.Uid, h.Gid, h.Mode = 0, 0, 0o755
	case workloadPath:
		h.Uid, h.Gid, h.Mode = 0, 0, 0o644
	}
	h.Uname, h.Gname = "", ""
	h.Xattrs, h.PAXRecords = nil, nil
	h.ModTime, h.AccessTime, h.ChangeTime = time.Unix(0, 0), time.Time{}, time.Time{}
	h.Format = tar.FormatPAX
	return w.WriteHeader(h)
}
