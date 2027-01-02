package helper

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"scuro/internal/helperipc"
	"scuro/internal/imagepublish"
	"scuro/internal/imagework"
)

// Reconciliation holds stage leases and the per-image publication lock, never
// imageWorkMu or the VM-control mutex. In particular, a failed start may release
// its pin while it still holds the image lock: the reverse order would deadlock.
func (s *Server) reconcileImages(image string) helperipc.Response {
	p := imagepublish.Publisher{ImagesDir: s.cfg.ImagesDir, Name: image, RequireRoot: s.cfg.requireRoot(),
		Validate: func(parent, name string) (uint64, error) {
			keys, err := LoadTrustedKeys(s.cfg.ImageKeysDir, s.cfg.requireRoot())
			if err != nil {
				return 0, err
			}
			img, err := LoadImage(parent, name, s.cfg.requireRoot(), keys)
			if err != nil {
				return 0, err
			}
			if img.Disk != nil {
				return 0, errors.New("only the update of a native image can be finished this way")
			}
			return img.Release, nil
		},
		Minimum: func() (uint64, error) { return ReadMinRelease(s.cfg.MinReleaseDir, image, s.cfg.requireRoot()) },
		RaiseMinimum: func(release uint64) error {
			if err := RaiseMinRelease(s.cfg.MinReleaseDir, image, release, s.cfg.requireRoot()); err != nil {
				return err
			}
			// RaiseMinRelease is a no-op for an already-matching record. A
			// previous interrupted fsync may still need its durability finished.
			for _, item := range []struct {
				path string
				dir  bool
			}{
				{filepath.Join(s.cfg.MinReleaseDir, image), false}, {s.cfg.MinReleaseDir, true},
			} {
				if err := checkOwned(item.path, item.dir, s.cfg.requireRoot()); err != nil {
					return err
				}
				f, err := os.OpenFile(item.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
				if err != nil {
					return err
				}
				if err := errors.Join(f.Sync(), f.Close()); err != nil {
					return err
				}
			}
			return nil
		},
	}
	rows, err := imagework.Reconcile(s.cfg.ImagesDir, image, s.cfg.requireRoot(), func(path string, record imagework.Record) (string, error) {
		return p.Reconcile(path, record.Digest)
	})
	var out helperipc.Response
	for _, row := range rows {
		out.ImageRecovery = append(out.ImageRecovery, helperipc.ImageRecovery{
			Path: filepath.Base(row.Path), State: row.State, Reason: row.Reason,
		})
		if row.State != "reconciled" {
			out.Error = "some updates are still in progress or could not be finished"
		}
	}
	if err != nil {
		out.Error = fmt.Sprintf("the check of the interrupted updates stopped early. The results until then are in the list: %v", err)
	}
	return out
}
