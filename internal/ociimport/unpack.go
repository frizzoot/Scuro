package ociimport

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

// Stats says what an unpack did, for the summary the user confirms.
// Entry records guest metadata independently of the unprivileged staging tree.
type Entry struct {
	UID, GID int
	Mode     fs.FileMode
}

type Stats struct {
	Metadata                         map[string]Entry // guest paths, relative to root; "." is root
	Files, Dirs, Symlinks, Hardlinks int
	Bytes                            int64
	SkippedSpecial                   int // device nodes, fifos and sockets
	DroppedSetuid                    int // files that had a setuid or setgid bit
}

type unpacker struct {
	root string
	lim  Limits
	st   Stats

	entries      int
	payloadBytes int64
	decoded      int64                  // bytes of the uncompressed layers, with headers and padding
	dirMode      map[string]fs.FileMode // final modes, applied last
}

// Unpack writes the image's filesystem into dest, which must be an existing
// empty directory. On any error the caller should delete dest: it may be half
// filled. Files stay owned by the calling user; Metadata records original guest
// IDs and modes independently, setuid and setgid bits are dropped, and device
// nodes, fifos and sockets are skipped.
func (img *Image) Unpack(dest string, lim Limits) (*Stats, error) {
	ents, err := os.ReadDir(dest)
	if err != nil {
		return nil, err
	}
	if len(ents) != 0 {
		return nil, fmt.Errorf("%s is not empty", dest)
	}
	root, err := filepath.Abs(dest)
	if err != nil {
		return nil, err
	}
	u := &unpacker{root: root, lim: lim, dirMode: map[string]fs.FileMode{}}
	u.st.Metadata = map[string]Entry{".": {Mode: 0o755}}
	for i, name := range img.Layers {
		// Whiteouts only affect lower layers, regardless of where their
		// headers appear in the tar. Stream twice rather than buffering a layer.
		entryBase, byteBase, decodedBase := u.entries, u.payloadBytes, u.decoded
		for _, deletions := range []bool{true, false} {
			// Enforce the same limits independently in both passes, even
			// if the archive is modified between opens. Count the layer once.
			u.entries, u.payloadBytes, u.decoded = entryBase, byteBase, decodedBase
			rc, err := img.openLayer(name)
			if err != nil {
				return nil, err
			}
			err = errors.Join(u.layer(rc, img.Config.RootFS.DiffIDs[i], deletions), rc.Close())
			if err != nil {
				return nil, fmt.Errorf("layer %d: %w", i+1, err)
			}
		}
	}
	// Directory modes last, so a read-only directory does not stop its own
	// contents from being written. Deepest first.
	dirs := make([]string, 0, len(u.dirMode))
	for d := range u.dirMode {
		dirs = append(dirs, d)
	}
	depth := func(p string) int {
		if p == "." {
			return -1
		}
		return strings.Count(p, "/")
	}
	sort.Slice(dirs, func(i, j int) bool { return depth(dirs[i]) > depth(dirs[j]) })
	for _, d := range dirs {
		if err := os.Chmod(filepath.Join(u.root, d), u.dirMode[d]); err != nil {
			return nil, err
		}
	}
	return &u.st, nil
}

// clean turns a tar path into a path relative to the root. It refuses ".."
// and anything else that could leave the root. "" means the root itself.
func (u *unpacker) clean(name string) (string, error) {
	if len(name) > u.lim.MaxPathLen {
		return "", errors.New("path too long")
	}
	if strings.ContainsRune(name, 0) {
		return "", errors.New("path contains a NUL byte")
	}
	n := strings.TrimLeft(name, "/")
	var parts []string
	for _, p := range strings.Split(n, "/") {
		switch p {
		case "", ".":
		case "..":
			return "", fmt.Errorf("path %q goes up a directory", name)
		default:
			if len(p) > 255 {
				return "", fmt.Errorf("path %q has a name over 255 bytes", name)
			}
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, "/"), nil
}

// forget drops the recorded metadata and pending directory modes of rel and,
// when rel was a directory, of everything below it, for a path that is being
// replaced or deleted. Every directory the unpacker makes is in dirMode, so a
// path that is not there has nothing below it and needs no scan: without that
// shortcut each file would walk every earlier entry.
func (u *unpacker) forget(rel string) {
	delete(u.st.Metadata, rel)
	if _, wasDir := u.dirMode[rel]; !wasDir {
		return
	}
	delete(u.dirMode, rel)
	for p := range u.st.Metadata {
		if strings.HasPrefix(p, rel+"/") {
			delete(u.st.Metadata, p)
		}
	}
	for d := range u.dirMode {
		if strings.HasPrefix(d, rel+"/") {
			delete(u.dirMode, d)
		}
	}
}

// parents makes sure every directory above rel exists and is a real
// directory, never a symlink, so nothing is ever written through a link.
func (u *unpacker) parents(rel string) error {
	dir := path.Dir(rel)
	if dir == "." {
		return nil
	}
	cur := ""
	for _, p := range strings.Split(dir, "/") {
		cur = path.Join(cur, p)
		full := filepath.Join(u.root, cur)
		fi, err := os.Lstat(full)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if err := os.Mkdir(full, 0o700); err != nil {
				return err
			}
			u.dirMode[cur] = 0o755
			u.st.Metadata[cur] = Entry{Mode: 0o755}
		case err != nil:
			return err
		case fi.Mode()&fs.ModeSymlink != 0:
			return fmt.Errorf("%q would be written through the symlink %q", rel, cur)
		case !fi.IsDir():
			return fmt.Errorf("%q needs %q to be a directory, but it is a file", rel, cur)
		}
	}
	return nil
}

// maxTrailer is how much may follow the end marker of a layer's tar. Writers
// fill up their last block, which has 10 KiB in GNU tar and can be larger.
const maxTrailer = 1 << 20

// maxDecoded bounds the uncompressed layers: the files, and for each entry its
// header, the padding and some extended attributes. A small compressed layer
// can decode to far more than that.
func (l Limits) maxDecoded() int64 {
	return l.MaxBytes + int64(l.MaxEntries)*(2<<10) + int64(l.MaxLayers)*maxTrailer
}

// boundedLayer is the uncompressed stream of one layer.
type boundedLayer struct {
	r io.Reader
	u *unpacker
}

func (b boundedLayer) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if b.u.decoded += int64(n); b.u.decoded > b.u.lim.maxDecoded() {
		return 0, errors.New("the image unpacks to more than the size limit")
	}
	return n, err
}

func (u *unpacker) layer(rc io.Reader, wantDiff string, deletions bool) error {
	h := sha256.New()
	rc = io.TeeReader(boundedLayer{rc, u}, h)
	tr := tar.NewReader(rc)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		rel, err := u.clean(hdr.Name)
		if err != nil {
			return err
		}
		whiteout := strings.HasPrefix(path.Base(rel), ".wh.")
		u.entries++
		if u.entries > u.lim.MaxEntries {
			return errors.New("too many entries")
		}
		if hdr.Size != 0 {
			if hdr.Size < 0 || hdr.Size > u.lim.MaxFileBytes {
				return fmt.Errorf("%s: file of %d bytes is over the limit", hdr.Name, hdr.Size)
			}
			if hdr.Size > u.lim.MaxBytes-u.payloadBytes {
				return errors.New("the image unpacks to more than the size limit")
			}
			u.payloadBytes += hdr.Size
		}
		if whiteout && (hdr.Size != 0 || hdr.Typeflag != tar.TypeReg) {
			return fmt.Errorf("%s: whiteout must be an empty regular file", hdr.Name)
		}
		if deletions {
			if whiteout {
				if err := u.whiteout(rel, path.Base(rel)); err != nil {
					return fmt.Errorf("%s: %w", hdr.Name, err)
				}
			}
		} else if !whiteout {
			if err := u.entry(hdr, tr); err != nil {
				return fmt.Errorf("%s: %w", hdr.Name, err)
			}
		}
	}
	// The tar reader stops at the end marker; hash the padding after it too.
	if n, err := io.Copy(io.Discard, io.LimitReader(rc, maxTrailer+1)); err != nil {
		return err
	} else if n > maxTrailer {
		return errors.New("the layer goes on after the end of its files")
	}
	if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != wantDiff {
		return fmt.Errorf("the layer does not match the image config (diff ID %s, expected %s)", got, wantDiff)
	}
	return nil
}

func (u *unpacker) entry(hdr *tar.Header, tr *tar.Reader) error {
	rel, err := u.clean(hdr.Name)
	if err != nil {
		return err
	}
	if hdr.Uid < 0 || hdr.Gid < 0 || uint64(hdr.Uid) >= 1<<32-1 || uint64(hdr.Gid) >= 1<<32-1 {
		return errors.New("file owner/group must fit Linux IDs and cannot use the reserved all-ones ID")
	}
	meta := Entry{UID: hdr.Uid, GID: hdr.Gid, Mode: fs.FileMode(hdr.Mode & 0o777)}
	if hdr.Mode&0o1000 != 0 {
		meta.Mode |= fs.ModeSticky
	}
	if rel == "" {
		if hdr.Typeflag != tar.TypeDir {
			return errors.New("root entry must be a directory")
		}
		u.st.Metadata["."] = meta
		u.dirMode["."] = meta.Mode
		return nil
	}
	if err := u.parents(rel); err != nil {
		return err
	}
	full := filepath.Join(u.root, rel)
	mode := fs.FileMode(hdr.Mode & 0o777)
	if hdr.Mode&0o1000 != 0 {
		mode |= fs.ModeSticky
	}

	switch hdr.Typeflag {
	case tar.TypeDir:
		if fi, err := os.Lstat(full); err == nil && !fi.IsDir() {
			u.forget(rel)
			if err := os.RemoveAll(full); err != nil {
				return err
			}
		}
		if err := os.Mkdir(full, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		u.dirMode[rel] = mode
		u.st.Metadata[rel] = meta
		u.st.Dirs++
	case tar.TypeReg:
		if hdr.Size < 0 || hdr.Size > u.lim.MaxFileBytes {
			return fmt.Errorf("file of %d bytes is over the limit", hdr.Size)
		}
		if u.st.Bytes+hdr.Size > u.lim.MaxBytes {
			return errors.New("the image unpacks to more than the size limit")
		}
		u.forget(rel)
		if err := os.RemoveAll(full); err != nil {
			return err
		}
		f, err := os.OpenFile(full, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			return err
		}
		_, err = io.CopyN(f, tr, hdr.Size)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		if hdr.Mode&0o6000 != 0 {
			u.st.DroppedSetuid++
		}
		if err := os.Chmod(full, mode); err != nil {
			return err
		}
		u.st.Bytes += hdr.Size
		u.st.Metadata[rel] = meta
		u.st.Files++
	case tar.TypeSymlink:
		if len(hdr.Linkname) > u.lim.MaxPathLen || strings.ContainsRune(hdr.Linkname, 0) || hdr.Linkname == "" {
			return errors.New("bad symlink target")
		}
		u.forget(rel)
		if err := os.RemoveAll(full); err != nil {
			return err
		}
		// The target is left as written: it means something inside the
		// finished image, and is never followed on this host.
		if err := os.Symlink(hdr.Linkname, full); err != nil {
			return err
		}
		meta.Mode = 0o777
		u.st.Metadata[rel] = meta
		u.st.Symlinks++
	case tar.TypeLink:
		trel, err := u.clean(hdr.Linkname)
		if err != nil || trel == "" || trel == rel {
			return fmt.Errorf("bad hard link target %q", hdr.Linkname)
		}
		if err := u.parents(trel); err != nil {
			return err
		}
		tfull := filepath.Join(u.root, trel)
		fi, err := os.Lstat(tfull)
		if err != nil || !fi.Mode().IsRegular() {
			return fmt.Errorf("hard link target %q is not a file in the image", hdr.Linkname)
		}
		u.forget(rel)
		if err := os.RemoveAll(full); err != nil {
			return err
		}
		if err := os.Link(tfull, full); err != nil {
			return err
		}
		u.st.Metadata[rel] = u.st.Metadata[trel]
		u.st.Hardlinks++
	case tar.TypeXGlobalHeader:
	default: // devices, fifos, sockets: the guest makes its own /dev
		u.st.SkippedSpecial++
	}
	return nil
}

// whiteout applies a deletion marker: ".wh.NAME" removes NAME, and
// ".wh..wh..opq" empties the directory of what lower layers put there.
func (u *unpacker) whiteout(rel, base string) error {
	name := strings.TrimPrefix(base, ".wh.")
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("invalid whiteout target %q", name)
	}
	dir := path.Dir(rel)
	if dir == "." {
		dir = ""
	}
	// Walk every lower-layer parent without following symlinks. Do not make
	// missing directories: upper-layer entries have not been applied yet.
	cur := ""
	if dir != "" {
		for _, part := range strings.Split(dir, "/") {
			cur = path.Join(cur, part)
			fi, err := os.Lstat(filepath.Join(u.root, cur))
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			if fi.Mode().IsRegular() || cur == dir && base == ".wh..wh..opq" && !fi.IsDir() {
				// This layer puts a directory in the place of a lower layer's
				// file or link, so there is nothing below it to delete.
				return nil
			}
			if !fi.IsDir() {
				return fmt.Errorf("whiteout parent %q is not a real directory", cur)
			}
		}
	}
	switch {
	case base == ".wh..wh..opq":
		ents, err := os.ReadDir(filepath.Join(u.root, dir))
		if err != nil {
			return err
		}
		for _, e := range ents {
			victim := path.Join(dir, e.Name())
			u.forget(victim)
			if err := os.RemoveAll(filepath.Join(u.root, victim)); err != nil {
				return err
			}
		}
	case strings.HasPrefix(base, ".wh..wh."):
		// Other housekeeping names (aufs): nothing to do.
	default:
		victim := path.Join(dir, name)
		u.forget(victim)
		if err := os.RemoveAll(filepath.Join(u.root, victim)); err != nil {
			return err
		}
	}
	return nil
}
