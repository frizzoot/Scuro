package peer

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// UpdateStore is used only by the administrator CLI, never by the daemon or
// helper socket. Serialize the read/modify/write across administrator processes.
func UpdateStore(dir, action string, entry Peer) error {
	if !ValidName(entry.Name) {
		return errors.New("invalid peer name")
	}
	switch action {
	case "add":
		if err := entry.validate(); err != nil {
			return err
		}
	case "remove":
		if entry.Address != "" || entry.Fingerprint != "" {
			return errors.New("removing a peer takes only its name")
		}
	case "address":
		if entry.Fingerprint != "" {
			return errors.New("changing an address cannot change a pinned key")
		}
	default:
		return errors.New("unknown peer store action")
	}
	if !filepath.IsAbs(dir) {
		return errors.New("peer directory must be absolute")
	}
	// Before creation and after it: a caller-controlled parent must not be able
	// to rename a root-owned leaf between validation and publication.
	if err := safeParents(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := safeParents(dir); err != nil {
		return err
	}
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer d.Close()
	st, err := d.Stat()
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0o022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("peer directory must belong to the administrator and not be writable by others")
	}
	lock, err := os.OpenFile(filepath.Join(dir, ".peers.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	st, err = lock.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("unsafe peer store lock")
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("another peer update is in progress: %w", err)
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	s, err := LoadStore(dir)
	if err != nil {
		return err
	}
	switch action {
	case "add":
		entry.PairedAt = time.Now().UTC()
		err = s.Add(entry)
	case "address":
		err = s.SetAddress(entry.Name, entry.Address)
	case "remove":
		if !s.Remove(entry.Name) {
			err = fmt.Errorf("no peer called %s", entry.Name)
		}
	}
	if err != nil {
		return err
	}
	return s.Save(dir)
}

// safeParents checks, for root, that nobody else can change the directories
// above dir. One that does not exist yet passes.
func safeParents(dir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	for parent := filepath.Dir(filepath.Clean(dir)); ; parent = filepath.Dir(parent) {
		st, err := os.Lstat(parent)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err == nil {
			uid := st.Sys().(*syscall.Stat_t).Uid
			safeSticky := uid == 0 && st.Mode()&os.ModeSticky != 0
			if !st.IsDir() || uid != 0 || (st.Mode().Perm()&0o022 != 0 && !safeSticky) {
				return errors.New("peer directory has an unsafe parent")
			}
		}
		if parent == filepath.Dir(parent) {
			return nil
		}
	}
}
