// Package filecopy packs files into a tar stream and unpacks one safely. It
// is how `scuro cp` moves files through the guest agent, with no sshd in the
// VM, and it runs on both ends: whatever comes out of a VM is untrusted, so
// Unpack only creates plain files and directories under the destination it
// is given (through os.Root, so no name or symlink can leave it) and never
// keeps set-id bits.
package filecopy

import (
	"archive/tar"
	"bufio"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// Limits on what one transfer may contain.
const (
	MaxEntries = 1 << 20
	MaxNameLen = 4096
)

// Pack writes the named files, and with recursive the contents of named
// directories, to w as a tar stream. Names in the archive start at the base
// name of each path. Anything that is not a regular file or a directory
// (symlinks, devices, sockets) is an error, so nothing is followed.
func Pack(w io.Writer, paths []string, recursive bool) error {
	bw := bufio.NewWriterSize(w, 32<<10)
	pk := packer{tw: tar.NewWriter(bw)}
	for _, p := range paths {
		if err := pk.add(filepath.Clean(p), recursive); err != nil {
			return err
		}
	}
	if err := pk.tw.Close(); err != nil {
		return err
	}
	return bw.Flush()
}

type packer struct {
	tw *tar.Writer
	n  int
}

func (pk *packer) add(p string, recursive bool) error {
	base := filepath.Base(p)
	if base == "." || base == ".." || base == string(filepath.Separator) {
		return fmt.Errorf("%s: name a file or directory, not the root, the current or the parent directory", p)
	}
	info, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return pk.file(hostFiles{}, p, p, base, info)
	}
	if !recursive {
		return fmt.Errorf("%s is a directory (use -r)", p)
	}
	// Everything below is opened inside this directory, so a directory that is
	// replaced with a link during the copy leads nowhere else.
	root, err := os.OpenRoot(p)
	if err != nil {
		return err
	}
	defer root.Close()
	return pk.dir(root, ".", p, base, info)
}

func (pk *packer) dir(root *os.Root, rel, shown, name string, info fs.FileInfo) error {
	d, err := openSame(root, rel, shown, info)
	if err != nil {
		return err
	}
	entries, err := d.ReadDir(-1)
	d.Close()
	if err != nil {
		return err
	}
	if err := pk.header(name+"/", info); err != nil {
		return err
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	for _, e := range entries {
		rel, shown, name := path.Join(rel, e.Name()), filepath.Join(shown, e.Name()), name+"/"+e.Name()
		info, err := root.Lstat(rel)
		if err != nil {
			return err
		}
		if info.IsDir() {
			err = pk.dir(root, rel, shown, name, info)
		} else {
			err = pk.file(root, rel, shown, name, info)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (pk *packer) file(in files, p, shown, name string, info fs.FileInfo) error {
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file or directory", shown)
	}
	f, err := openSame(in, p, shown, info)
	if err != nil {
		return err
	}
	defer f.Close()
	// The size now, not the one from before the file was opened.
	if info, err = f.Stat(); err != nil {
		return err
	}
	if err := pk.header(name, info); err != nil {
		return err
	}
	_, err = io.CopyN(pk.tw, f, info.Size())
	if err == io.EOF {
		return fmt.Errorf("%s became shorter during the copy", shown)
	}
	return err
}

func (pk *packer) header(name string, info fs.FileInfo) error {
	if pk.n++; pk.n > MaxEntries {
		return fmt.Errorf("more than %d files", MaxEntries)
	}
	h, err := tar.FileInfoHeader(info, "")
	if err != nil {
		return err
	}
	h.Name = name
	h.Uid, h.Gid, h.Uname, h.Gname = 0, 0, "", ""
	return pk.tw.WriteHeader(h)
}

// openSame opens the file that info describes for reading. Another one that
// took its name since then, such as a link or a pipe, is refused, and opening
// it never waits.
func openSame(in files, name, shown string, info fs.FileInfo) (*os.File, error) {
	f, err := in.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if now, err := f.Stat(); err != nil || !same(info, now) {
		f.Close()
		return nil, fmt.Errorf("%s was replaced during the copy", shown)
	}
	return f, nil
}

// same compares the kind too: a new pipe can get the number of a removed file.
func same(a, b fs.FileInfo) bool {
	return os.SameFile(a, b) && a.Mode().Type() == b.Mode().Type()
}

// Want is what a receiver asked for. The sender chooses the names in the
// stream, so a VM could name a file that nobody asked for and replace the one
// the receiver has under that name.
type Want struct {
	Name      string // the base name of the requested path
	Recursive bool   // a directory may come, with what is in it
	// Room, when set, is how many bytes of files may still come. Unpack takes
	// each file from it, so one Room can be the limit of several copies.
	Room *int64
	// MaxBytes bounds the incoming tar stream including headers and padding.
	// Zero leaves the stream unlimited. Room separately bounds file contents.
	MaxBytes int64
}

// StreamLimit allows room for each entry's tar and extended path headers,
// padding, and the two end blocks. A single-file request needs one entry.
func StreamLimit(payload int64, recursive bool) int64 {
	entries := int64(1)
	if recursive {
		entries = MaxEntries
	}
	return payload + entries*(MaxNameLen+4096) + 1024
}

// A synthetic EOF at a byte limit would make tar accept a missing trailer.
type archiveBudget struct{ io.LimitedReader }

func (r *archiveBudget) Read(p []byte) (int, error) {
	if r.N <= 0 {
		return 0, errors.New("copy archive exceeds the stream limit")
	}
	return r.LimitedReader.Read(p)
}

// check refuses an entry that is not the requested file or directory.
func (w *Want) check(h *tar.Header, name string) error {
	if w == nil || name == w.Name && (w.Recursive || h.Typeflag != tar.TypeDir) || w.Recursive && strings.HasPrefix(name, w.Name+"/") {
		return nil
	}
	return fmt.Errorf("refused %q. Only %q was requested", clip(name), clip(w.Name))
}

// take counts a file against Room before anything of it is written. The reader
// of the archive never gives more than the size in the header.
func (w *Want) take(h *tar.Header, name string) error {
	if w == nil || w.Room == nil {
		return nil
	}
	if h.Size > *w.Room {
		return fmt.Errorf("%q goes over the size limit of this copy", clip(name))
	}
	*w.Room -= h.Size
	return nil
}

// Unpack reads a tar stream from r into dest. With want, it takes only the
// requested file or directory.
//
// If dest is an existing directory, or ends with a slash (it is then made), the
// archive's entries are created inside it. Otherwise dest names a file and the
// archive must hold exactly one regular file, which is written there; the
// directory above dest must already exist.
//
// A copy that stops halfway leaves no part of the file it was writing. A file
// that was there before stays as it was.
//
// Inside a directory, nothing is written through a link or into a pipe or a
// device. A link that dest itself names is followed.
func Unpack(r io.Reader, dest string, want *Want) error {
	if dest == "" {
		return errors.New("no destination")
	}
	if want != nil && want.MaxBytes != 0 {
		r = &archiveBudget{io.LimitedReader{R: r, N: want.MaxBytes}}
	}
	tr := tar.NewReader(bufio.NewReaderSize(r, 32<<10))
	asDir := strings.HasSuffix(dest, "/")
	if fi, err := os.Stat(dest); err == nil && fi.IsDir() {
		asDir = true
	}
	if !asDir {
		return unpackFile(tr, dest, want)
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	root, err := os.OpenRoot(dest)
	if err != nil {
		return err
	}
	defer root.Close()
	for n := 0; ; n++ {
		h, err := tr.Next()
		if err == io.EOF {
			if n == 0 && want != nil {
				return errors.New("nothing to copy")
			}
			return nil
		}
		if err != nil {
			return err
		}
		if n >= MaxEntries {
			return fmt.Errorf("more than %d files", MaxEntries)
		}
		name, err := cleanName(h.Name)
		if err != nil {
			return err
		}
		if err := want.check(h, name); err != nil {
			return err
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := mkdirAll(root, name, h.FileInfo().Mode().Perm()); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := want.take(h, name); err != nil {
				return err
			}
			if dir := path.Dir(name); dir != "." {
				if err := mkdirAll(root, dir, 0o755); err != nil {
					return err
				}
			}
			if err := writeFile(root, name, h, tr, nil); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%s: only files and directories can be copied", h.Name)
		}
	}
}

func unpackFile(tr *tar.Reader, dest string, want *Want) error {
	h, err := tr.Next()
	if err == io.EOF {
		return errors.New("nothing to copy")
	}
	if err != nil {
		return err
	}
	if h.Typeflag != tar.TypeReg {
		return fmt.Errorf("%s: the destination %s is not a directory, so only one file can be copied to it", h.Name, dest)
	}
	name, err := cleanName(h.Name)
	if err == nil {
		err = want.check(h, name)
	}
	if err == nil {
		err = want.take(h, name)
	}
	if err != nil {
		return err
	}
	return writeFile(hostFiles{}, dest, h, tr, func() error {
		switch _, err := tr.Next(); err {
		case io.EOF:
			return nil
		case nil:
			return fmt.Errorf("more than one file to copy, so %s must be a directory (end it with a slash to make one)", dest)
		default:
			return err
		}
	})
}

// files is where a copy writes: a destination directory (os.Root), or any path
// that the user named (hostFiles).
type files interface {
	OpenFile(name string, flag int, perm os.FileMode) (*os.File, error)
	Lstat(name string) (os.FileInfo, error)
	Rename(from, to string) error
	Remove(name string) error
}

type hostFiles struct{}

func (hostFiles) OpenFile(name string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(name, flag, perm)
}
func (hostFiles) Lstat(name string) (os.FileInfo, error) { return os.Lstat(name) }
func (hostFiles) Rename(from, to string) error           { return os.Rename(from, to) }
func (hostFiles) Remove(name string) error               { return os.Remove(name) }

// writeFile writes one file from r. A new file that is not complete is
// removed. An existing one is replaced only when the new one is complete, and
// when complete, if it is given, agrees. Where beside finds that only a write
// into the old file will do, a copy that fails leaves part of the new content.
func writeFile(in files, name string, h *tar.Header, r io.Reader, complete func() error) error {
	info, err := in.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		f, err := in.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, filePerm(h))
		if err != nil {
			return err
		}
		if err = fill(f, name, h, r, complete); err != nil {
			in.Remove(name)
		}
		return err
	}
	if err != nil {
		return err
	}
	if _, named := in.(hostFiles); !named && !info.Mode().IsRegular() {
		return fmt.Errorf("%q exists and is not a file, so it was not replaced", clip(name))
	}
	if f, tmp := beside(in, name, info); f != nil {
		err := fill(f, name, h, r, complete)
		if err == nil {
			err = in.Rename(tmp, name)
		}
		if err != nil {
			in.Remove(tmp)
		}
		return err
	}
	flag := os.O_WRONLY
	if info.Mode().IsRegular() {
		flag |= syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	}
	f, err := in.OpenFile(name, flag, 0)
	if err != nil {
		return err
	}
	now, err := f.Stat()
	if err == nil && info.Mode().IsRegular() && !same(info, now) {
		err = fmt.Errorf("%q was replaced during the copy", clip(name))
	}
	if err == nil && now.Mode().IsRegular() {
		err = f.Truncate(0)
	}
	if err != nil {
		f.Close()
		return err
	}
	return fill(f, name, h, r, complete)
}

// fill writes the content into f and closes it.
func fill(f *os.File, name string, h *tar.Header, r io.Reader, complete func() error) error {
	err := room(f, name, h.Size)
	if err == nil {
		_, err = io.Copy(f, r)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && complete != nil {
		err = complete()
	}
	return err
}

// room refuses a file that does not fit, before any of it is written. The
// sender chooses the size, and a full disk stops more than this copy.
func room(f *os.File, name string, size int64) error {
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil
	}
	var st syscall.Statfs_t
	if err := syscall.Fstatfs(int(f.Fd()), &st); err != nil || st.Blocks == 0 {
		return nil // the writes themselves tell
	}
	if free := st.Bavail * uint64(st.Bsize); uint64(size) > free {
		return fmt.Errorf("%q needs %d MiB, and %d MiB is free there", clip(name), (size-1)>>20+1, free>>20)
	}
	return nil
}

// beside makes an empty file next to name that can take its place, with the
// same owner and permissions. It returns nil when only a write into the old
// file keeps what the user has: a link, a device, a file with more than one
// name, one whose owner this account cannot give, or one in a directory that this
// account cannot change. A write into a file that is read-only then fails, as it
// should.
func beside(in files, name string, old os.FileInfo) (*os.File, string) {
	was, ok := old.Sys().(*syscall.Stat_t)
	if !ok || !old.Mode().IsRegular() || was.Nlink != 1 {
		return nil, ""
	}
	// Another file, a link or a pipe may have taken the name since.
	f, err := in.OpenFile(name, os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, ""
	}
	now, err := f.Stat()
	f.Close()
	if err != nil || !same(old, now) {
		return nil, ""
	}
	tmp := path.Join(path.Dir(name), ".scuro-"+rand.Text())
	f, err = in.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, ""
	}
	info, err := f.Stat()
	if err == nil {
		if now, ok := info.Sys().(*syscall.Stat_t); !ok || now.Uid != was.Uid || now.Gid != was.Gid {
			err = f.Chown(int(was.Uid), int(was.Gid))
		}
	}
	if err == nil {
		err = f.Chmod(old.Mode().Perm())
	}
	if err != nil {
		f.Close()
		in.Remove(tmp)
		return nil, ""
	}
	return f, tmp
}

func filePerm(h *tar.Header) os.FileMode {
	return (h.FileInfo().Mode().Perm() | 0o600) &^ 0o022
}

// cleanName checks an archive name: relative, no "..", no NUL, not too long.
func cleanName(n string) (string, error) {
	if n == "" || len(n) > MaxNameLen || strings.ContainsRune(n, 0) || path.IsAbs(n) {
		return "", fmt.Errorf("refused name %q", clip(n))
	}
	c := path.Clean(n)
	if c == "." || c == ".." || strings.HasPrefix(c, "../") {
		return "", fmt.Errorf("refused name %q", clip(n))
	}
	return c, nil
}

func clip(s string) string {
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

func mkdirAll(root *os.Root, name string, perm os.FileMode) error {
	cur := ""
	for _, part := range strings.Split(name, "/") {
		cur = path.Join(cur, part)
		err := root.Mkdir(cur, (perm|0o700)&^0o022)
		if errors.Is(err, fs.ErrExist) {
			var info fs.FileInfo
			if info, err = root.Lstat(cur); err == nil && !info.IsDir() {
				err = fmt.Errorf("%q exists and is not a directory, so nothing was copied into it", clip(cur))
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}
