package daemon

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// DefaultUsersFile lists the users who may run the scuro CLI, one uid per
// line. Root writes it (scuro user add/rm, or the installer); the daemon
// reads it again whenever it changes, so a new user needs no restart.
const DefaultUsersFile = "/etc/scuro/users"

// maxUsersFile bounds the file the daemon reads.
const MaxUsersFile = 64 << 10

// Users answers whether a uid may use the CLI socket. Root and the daemon's
// own uid always may. The list comes from a root-owned file that no other
// user can change; a file that anyone else could change is not trusted, and
// then only root and the daemon's uid are allowed.
type Users struct {
	Path string
	Self int
	// Fixed, when set, is used instead of the file (tests).
	Fixed map[int]bool
	// Warn, when set, reports a users file that cannot be used.
	Warn func(msg string, args ...any)

	mu     sync.Mutex
	loaded bool
	stamp  usersStamp
	uids   map[int]bool
}

// usersStamp is what makes the cached list stale: any change to the file,
// or to who may change it or its directory.
type usersStamp struct {
	dev, ino        uint64
	size            int64
	mtime           time.Time
	mode, dirMode   os.FileMode
	owner, dirOwner uint32
}

// Allowed reports whether uid may use the CLI.
func (u *Users) Allowed(uid int) bool {
	if uid == 0 || uid == u.Self {
		return true
	}
	if u.Fixed != nil {
		return u.Fixed[uid]
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.refresh()
	return u.uids[uid]
}

// refresh rereads the file when it changed. Call with u.mu held.
func (u *Users) refresh() {
	stamp := usersStamp{}
	st, err := os.Lstat(u.Path)
	if err == nil {
		stamp = usersStamp{size: st.Size(), mtime: st.ModTime(), mode: st.Mode()}
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			stamp.dev, stamp.ino, stamp.owner = uint64(sys.Dev), sys.Ino, sys.Uid
		}
		if dst, err := os.Stat(filepath.Dir(u.Path)); err == nil {
			stamp.dirMode = dst.Mode()
			if sys, ok := dst.Sys().(*syscall.Stat_t); ok {
				stamp.dirOwner = sys.Uid
			}
		}
	}
	if u.loaded && stamp == u.stamp {
		return
	}
	u.loaded, u.stamp, u.uids = true, stamp, nil
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			u.report("users file unreadable; only root may use the CLI", "path", u.Path, "err", err)
		}
		return
	}
	uids, err := ReadUsersFile(u.Path)
	if err != nil {
		u.report("users file ignored; only root may use the CLI", "path", u.Path, "err", err)
		return
	}
	u.uids = make(map[int]bool, len(uids))
	for _, n := range uids {
		u.uids[n] = true
	}
}

func (u *Users) report(msg string, args ...any) {
	if u.Warn != nil {
		u.Warn(msg, args...)
	}
}

// ReadUsersFile reads a users file and checks that only root can change it:
// owned by root, not writable by group or others, a regular file, in a
// directory that is root's too.
func ReadUsersFile(path string) ([]int, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := rootOnly(f, path); err != nil {
		return nil, err
	}
	dirPath := filepath.Dir(path)
	dir, err := os.Open(dirPath)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	if err := rootOnly(dir, dirPath); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxUsersFile+1))
	if err != nil {
		return nil, err
	}
	return ParseUsers(data)
}

func rootOnly(f *os.File, path string) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys.Uid != 0 {
		return fmt.Errorf("%s is not owned by root", path)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s can be changed by users other than root", path)
	}
	if !st.Mode().IsRegular() && !st.IsDir() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	return nil
}

// ParseUserID accepts Linux UIDs, reserving the all-ones sentinel.
func ParseUserID(text string) (int, error) {
	n, err := strconv.ParseUint(text, 10, 32)
	if err != nil || n == 1<<32-1 || uint64(int(^uint(0)>>1)) < n {
		return 0, fmt.Errorf("%q is not a user id", text)
	}
	return int(n), nil
}

// ParseUsers reads one uid per line. Blank lines and text after # are
// ignored, so a line can carry the user's name as a note.
func ParseUsers(data []byte) ([]int, error) {
	if len(data) > MaxUsersFile {
		return nil, fmt.Errorf("users file is larger than %d bytes", MaxUsersFile)
	}
	var out []int
	for i, line := range bytes.Split(data, []byte("\n")) {
		if j := bytes.IndexByte(line, '#'); j >= 0 {
			line = line[:j]
		}
		s := strings.TrimSpace(string(line))
		if s == "" {
			continue
		}
		n, err := ParseUserID(s)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		out = append(out, n)
	}
	sort.Ints(out)
	return out, nil
}
