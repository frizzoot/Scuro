package session

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

const (
	// maxEntries is how many files and directories one copy can have.
	maxEntries = 1 << 20
	// maxPadding is what can follow the end of an archive. Programs fill its last
	// block, which is smaller.
	maxPadding = 1 << 20
)

// Pack writes the files and the directories in directory to out, as a tar archive.
func Pack(folder string, out io.Writer) error {
	root, err := os.OpenRoot(folder)
	if err != nil {
		return err
	}
	defer root.Close()
	w := tar.NewWriter(out)
	err = fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || name == "." {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		h := &tar.Header{Format: tar.FormatPAX, Name: name, Mode: int64(private(info.Mode())), ModTime: info.ModTime()}
		switch {
		case info.IsDir():
			h.Typeflag = tar.TypeDir
			return w.WriteHeader(h)
		case !info.Mode().IsRegular():
			return fmt.Errorf("%s is not a file or a directory", name)
		}
		f, err := root.Open(name)
		if err != nil {
			return err
		}
		defer f.Close()
		h.Typeflag, h.Size = tar.TypeReg, info.Size()
		if err := w.WriteHeader(h); err != nil {
			return err
		}
		_, err = io.CopyN(w, f, h.Size)
		return err
	})
	if err != nil {
		return err
	}
	return w.Close()
}

// Unpack makes the files and the directories of a tar archive in directory. It replaces
// nothing, and makes no links and no special files. Before each file and directory it
// asks room, with the size of the file, and an error of room ends the copy.
func Unpack(folder string, in io.Reader, room func(size int64) error) error {
	root, err := os.OpenRoot(folder)
	if err != nil {
		return err
	}
	defer root.Close()
	r := tar.NewReader(in)
	for n := 0; ; n++ {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		name := filepath.Clean(h.Name)
		if n >= maxEntries || name == "." || !filepath.IsLocal(h.Name) {
			return errors.New("the archive is not valid")
		}
		if err := room(h.Size); err != nil {
			return err
		}
		switch h.Typeflag {
		case tar.TypeDir:
			err = root.Mkdir(name, 0o700)
		case tar.TypeReg:
			err = unpackFile(root, name, h, r)
		default:
			return fmt.Errorf("%s is not a file or a directory", h.Name)
		}
		if err != nil {
			return err
		}
	}
	// Without the rest, the program that sends the archive fails.
	if n, err := io.Copy(io.Discard, io.LimitReader(in, maxPadding+1)); err != nil || n <= maxPadding {
		return err
	}
	return errors.New("the archive is not valid")
}

func unpackFile(root *os.Root, name string, h *tar.Header, r io.Reader) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, private(h.FileInfo().Mode()))
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	if closed := f.Close(); err == nil {
		err = closed
	}
	if err == nil {
		err = root.Chtimes(name, h.ModTime, h.ModTime)
	}
	return err
}

// private are the permissions for this account only. A program stays one.
func private(mode fs.FileMode) fs.FileMode {
	if mode.IsDir() || mode&0o100 != 0 {
		return 0o700
	}
	return 0o600
}
