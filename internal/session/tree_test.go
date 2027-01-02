package session

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func anySize(int64) error { return nil }

func TestPackAndUnpack(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	at := time.Unix(1_700_000_000, 0)
	files := map[string]string{"a": "text", "empty": "", "dir/b é": string(everyByte()), "dir/sub/run": "#!/bin/sh", strings.Repeat("long/", 40) + strings.Repeat("n", 200): "deep"}
	for name, text := range files {
		path := filepath.Join(from, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		mode := fs.FileMode(0o644)
		if strings.HasSuffix(name, "run") {
			mode = 0o755
		}
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	os.Mkdir(filepath.Join(from, "no files"), 0o755)
	var archive bytes.Buffer
	if err := Pack(from, &archive); err != nil {
		t.Fatal(err)
	}
	text := archive.Bytes()
	if err := Unpack(to, bytes.NewReader(text), anySize); err != nil {
		t.Fatal(err)
	}
	for name, want := range files {
		path := filepath.Join(to, name)
		got, err := os.ReadFile(path)
		info, _ := os.Stat(path)
		if err != nil || string(got) != want || !info.ModTime().Equal(at) {
			t.Errorf("%s: %v", name, err)
		}
		if mode := info.Mode().Perm(); mode != private(mode) || (mode == 0o700) != strings.HasSuffix(name, "run") {
			t.Errorf("%s has the mode %v", name, mode)
		}
	}
	if info, err := os.Stat(filepath.Join(to, "no files")); err != nil || !info.IsDir() {
		t.Error(err)
	}
	if err := Unpack(to, bytes.NewReader(text), anySize); !os.IsExist(err) {
		t.Error("replaced a file", err)
	}
	if err := Unpack(t.TempDir(), bytes.NewReader(text[:len(text)/2]), anySize); err == nil {
		t.Error("half of an archive is complete")
	}
	os.Symlink("/etc/passwd", filepath.Join(from, "link"))
	if err := Pack(from, io.Discard); err == nil || !strings.Contains(err.Error(), "link is not a file") {
		t.Error(err)
	}
}

// An archive from another program makes nothing outside the directory.
func TestUnpackRefuses(t *testing.T) {
	for name, headers := range map[string][]tar.Header{
		"parent":        {{Name: "../out", Typeflag: tar.TypeReg}},
		"inner parent":  {{Name: "a/../../out", Typeflag: tar.TypeReg}},
		"absolute":      {{Name: "/tmp/out", Typeflag: tar.TypeReg}},
		"itself":        {{Name: "./", Typeflag: tar.TypeDir}},
		"link":          {{Name: "a", Typeflag: tar.TypeSymlink, Linkname: "/etc"}},
		"hard link":     {{Name: "a", Typeflag: tar.TypeLink, Linkname: "/etc/passwd"}},
		"device":        {{Name: "a", Typeflag: tar.TypeChar}},
		"pipe":          {{Name: "a", Typeflag: tar.TypeFifo}},
		"without a dir": {{Name: "a/b", Typeflag: tar.TypeReg}},
		"twice":         {{Name: "a", Typeflag: tar.TypeReg}, {Name: "a", Typeflag: tar.TypeReg}},
	} {
		var archive bytes.Buffer
		w := tar.NewWriter(&archive)
		for _, h := range headers {
			if err := w.WriteHeader(&h); err != nil {
				t.Fatal(name, err)
			}
		}
		w.Close()
		parent := t.TempDir()
		folder := filepath.Join(parent, "in")
		os.Mkdir(folder, 0o700)
		if err := Unpack(folder, &archive, anySize); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if left, _ := os.ReadDir(parent); len(left) != 1 {
			t.Errorf("%s: %v", name, left)
		}
	}
}

// The caller knows each size before something is written, and can refuse it.
func TestUnpackAsksForRoom(t *testing.T) {
	var archive bytes.Buffer
	w := tar.NewWriter(&archive)
	for _, h := range []tar.Header{{Name: "a", Typeflag: tar.TypeReg, Size: 3}, {Name: "dir", Typeflag: tar.TypeDir}, {Name: "dir/b", Typeflag: tar.TypeReg, Size: 1 << 50}} {
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Name == "a" {
			w.Write([]byte("abc"))
		}
	}
	full := errors.New("full")
	var asked []int64
	folder := t.TempDir()
	err := Unpack(folder, &archive, func(size int64) error {
		asked = append(asked, size)
		if size > 1<<40 {
			return full
		}
		return nil
	})
	if err != full || !slices.Equal(asked, []int64{3, 0, 1 << 50}) {
		t.Errorf("%v %v", err, asked)
	}
	if left, _ := os.ReadDir(filepath.Join(folder, "dir")); len(left) != 0 {
		t.Error(left)
	}
}

// Data after the end of the archive is padding, and has a limit.
func TestUnpackEndsWithTheArchive(t *testing.T) {
	var end bytes.Buffer
	tar.NewWriter(&end).Close()
	if err := Unpack(t.TempDir(), io.MultiReader(bytes.NewReader(end.Bytes()), io.LimitReader(zeros{}, maxPadding)), anySize); err != nil {
		t.Error(err)
	}
	if err := Unpack(t.TempDir(), io.MultiReader(&end, zeros{}), anySize); err == nil {
		t.Error("read without an end")
	}
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) { clear(b); return len(b), nil }
