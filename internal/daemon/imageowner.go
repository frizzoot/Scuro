package daemon

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"scuro/internal/helperipc"
)

// imageOwners records which host uid signed an image with `scuro image sign`,
// so `image rm` and `image prune` follow the per-VM owner model: the signer
// and root may delete it, other users may not. Images that were never signed
// this way (built or imported with sudo, or installed before this record
// existed) have no owner, and any allowed uid may delete them, as before.
// Records live in the state directory (0700, the daemon's user) next to the
// saved VMs, or in memory when the daemon has none.
type imageOwners struct {
	mu  sync.Mutex
	dir string
	m   map[string]int
}

func (d *Daemon) imageOwners() *imageOwners {
	d.imgMu.Lock()
	defer d.imgMu.Unlock()
	if d.imgOwners == nil {
		o := &imageOwners{m: map[string]int{}}
		if s := d.saved(); s != nil && s.dir != "" {
			o.dir = filepath.Join(s.dir, "image-owners")
		}
		d.imgOwners = o
	}
	return d.imgOwners
}

func (o *imageOwners) openDir() error {
	if err := os.MkdirAll(o.dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(o.dir)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || !ok || int(st.Uid) != os.Geteuid() || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("unsafe image ownership directory %s", o.dir)
	}
	return nil
}

func (o *imageOwners) get(name string) (int, bool, error) {
	if !helperipc.ValidImageName(name) {
		return 0, false, fmt.Errorf("bad image name %q", name)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	previous, known := o.m[name]
	if o.dir == "" {
		return previous, known, nil
	}
	if err := o.openDir(); err != nil {
		return 0, false, err
	}
	f, err := os.OpenFile(filepath.Join(o.dir, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) && !known {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return 0, false, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > 64 {
		return 0, false, fmt.Errorf("invalid image owner record for %s", name)
	}
	data, err := io.ReadAll(io.LimitReader(f, 65))
	if err != nil {
		return 0, false, err
	}
	uid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || uid < 0 {
		return 0, false, fmt.Errorf("invalid image owner record for %s", name)
	}
	o.m[name] = uid
	return uid, true, nil
}

func (o *imageOwners) set(name string, uid int) error {
	if !helperipc.ValidImageName(name) {
		return fmt.Errorf("bad image name %q", name)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.dir != "" {
		if err := o.openDir(); err != nil {
			return err
		}
		if err := writeSavedFile(o.dir, name, uid); err != nil {
			return err
		}
	}
	o.m[name] = uid
	return nil
}

func (o *imageOwners) forget(name string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.dir != "" && helperipc.ValidImageName(name) {
		if err := os.Remove(filepath.Join(o.dir, name)); !errors.Is(err, os.ErrNotExist) && err != nil {
			return err
		}
	}
	delete(o.m, name)
	return nil
}

// canChangeImage reports whether uid may delete or re-sign the image: root, anyone when
// owners are off, anyone when the image has no recorded owner, else its owner.
func (d *Daemon) canChangeImage(uid int, name string) error {
	if d.NoOwners || uid == 0 {
		return nil
	}
	owner, ok, err := d.imageOwners().get(name)
	if err != nil {
		return fmt.Errorf("cannot verify the owner of image %s. Ask an administrator to inspect the owner record: %w", name, err)
	}
	if !ok || owner == uid {
		return nil
	}
	d.Log.Warn("refused: not the image's owner", "image", name, "uid", uid, "owner", owner)
	return fmt.Errorf("the image %s was signed by %s, and only they or root may delete or re-sign it", name, ownerName(owner))
}
