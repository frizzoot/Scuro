package filecopy

import (
	"archive/tar"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func write(t *testing.T, p, s string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), mode); err != nil {
		t.Fatal(err)
	}
}

func TestRoundTripDirectory(t *testing.T) {
	src := t.TempDir()
	write(t, filepath.Join(src, "proj/a.txt"), "alpha", 0o644)
	write(t, filepath.Join(src, "proj/sub/b.sh"), "beta", 0o755)
	var buf bytes.Buffer
	if err := Pack(&buf, []string{filepath.Join(src, "proj")}, true); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "out") + "/"
	if err := Unpack(&buf, dst, nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "proj/sub/b.sh")); string(b) != "beta" {
		t.Fatalf("content %q", b)
	}
	if fi, _ := os.Stat(filepath.Join(dst, "proj/sub/b.sh")); fi.Mode().Perm()&0o100 == 0 {
		t.Fatal("exec bit lost")
	}
}

func TestDirectoryNeedsR(t *testing.T) {
	src := t.TempDir()
	write(t, filepath.Join(src, "d/x"), "x", 0o644)
	if err := Pack(&bytes.Buffer{}, []string{filepath.Join(src, "d")}, false); err == nil || !strings.Contains(err.Error(), "-r") {
		t.Fatalf("got %v", err)
	}
}

func TestSingleFileToNamedDestination(t *testing.T) {
	src := t.TempDir()
	write(t, filepath.Join(src, "a.txt"), "hello", 0o600)
	var buf bytes.Buffer
	if err := Pack(&buf, []string{filepath.Join(src, "a.txt")}, false); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "renamed.txt")
	if err := Unpack(&buf, dst, nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "hello" {
		t.Fatalf("content %q", b)
	}
}

func TestTwoFilesToFileDestinationRefused(t *testing.T) {
	src := t.TempDir()
	write(t, filepath.Join(src, "a"), "1", 0o644)
	write(t, filepath.Join(src, "b"), "2", 0o644)
	var buf bytes.Buffer
	if err := Pack(&buf, []string{filepath.Join(src, "a"), filepath.Join(src, "b")}, false); err != nil {
		t.Fatal(err)
	}
	if err := Unpack(&buf, filepath.Join(t.TempDir(), "one"), nil); err == nil {
		t.Fatal("two files into one file name was accepted")
	}
}

func evil(t *testing.T, h tar.Header, body string) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	h.Size = int64(len(body))
	if err := tw.WriteHeader(&h); err != nil {
		t.Fatal(err)
	}
	tw.Write([]byte(body))
	tw.Close()
	return &buf
}

func TestUnpackRefusesEscapesAndSpecials(t *testing.T) {
	cases := map[string]tar.Header{
		"dotdot":   {Name: "../escape", Typeflag: tar.TypeReg, Mode: 0o644},
		"absolute": {Name: "/etc/passwd", Typeflag: tar.TypeReg, Mode: 0o644},
		"nested":   {Name: "a/../../escape", Typeflag: tar.TypeReg, Mode: 0o644},
		"symlink":  {Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc", Mode: 0o777},
		"device":   {Name: "dev", Typeflag: tar.TypeChar, Mode: 0o666},
		"hardlink": {Name: "hl", Typeflag: tar.TypeLink, Linkname: "x", Mode: 0o644},
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			dst := filepath.Join(parent, "dest") + "/"
			if err := Unpack(evil(t, h, ""), dst, nil); err == nil {
				t.Fatal("accepted")
			}
			ents, _ := os.ReadDir(parent)
			for _, e := range ents {
				if e.Name() != "dest" {
					t.Fatalf("wrote %s outside the destination", e.Name())
				}
			}
		})
	}
}

func TestUnpackDropsSetIDBits(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "d") + "/"
	h := tar.Header{Name: "suid", Typeflag: tar.TypeReg, Mode: 0o4755}
	if err := Unpack(evil(t, h, "x"), dst, nil); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dst, "suid"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		t.Fatalf("mode %v kept set-id bits", fi.Mode())
	}
}

func TestPackRefusesSymlink(t *testing.T) {
	src := t.TempDir()
	if err := os.Symlink("/etc/passwd", filepath.Join(src, "l")); err != nil {
		t.Skip(err)
	}
	if err := Pack(&bytes.Buffer{}, []string{filepath.Join(src, "l")}, false); err == nil {
		t.Fatal("packed a symlink")
	}
}

func TestUnpackDoesNotFollowSymlinkOutOfDestination(t *testing.T) {
	parent := t.TempDir()
	dst := filepath.Join(parent, "dest")
	outside := filepath.Join(parent, "outside")
	os.MkdirAll(dst, 0o755)
	os.MkdirAll(outside, 0o755)
	if err := os.Symlink(outside, filepath.Join(dst, "esc")); err != nil {
		t.Skip(err)
	}
	h := tar.Header{Name: "esc/pwned", Typeflag: tar.TypeReg, Mode: 0o644}
	if err := Unpack(evil(t, h, "x"), dst+"/", nil); err == nil {
		t.Fatal("followed a symlink out of the destination")
	}
	if _, err := os.Stat(filepath.Join(outside, "pwned")); err == nil {
		t.Fatal("file written outside the destination")
	}
}

func names(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return strings.Join(out, " ")
}

func TestUnpackTakesOnlyWhatWasRequested(t *testing.T) {
	file, dir := &Want{Name: "result.txt"}, &Want{Name: "out", Recursive: true}
	for _, tc := range []struct {
		name string
		kind byte
		want *Want
		ok   bool
	}{
		{"result.txt", tar.TypeReg, file, true},
		{"notes.txt", tar.TypeReg, file, false},
		{"result.txt/notes.txt", tar.TypeReg, file, false},
		{"result.txt", tar.TypeDir, file, false},
		{"out", tar.TypeReg, dir, true},
		{"out", tar.TypeDir, dir, true},
		{"out/a/b.txt", tar.TypeReg, dir, true},
		{"outside.txt", tar.TypeReg, dir, false},
		{"out/../notes.txt", tar.TypeReg, dir, false},
	} {
		dst := t.TempDir()
		write(t, filepath.Join(dst, "notes.txt"), "mine", 0o600)
		err := Unpack(evil(t, tar.Header{Name: tc.name, Typeflag: tc.kind, Mode: 0o755}, ""), dst, tc.want)
		if (err == nil) != tc.ok {
			t.Errorf("%s for %+v: %v", tc.name, *tc.want, err)
		}
		if b, _ := os.ReadFile(filepath.Join(dst, "notes.txt")); string(b) != "mine" {
			t.Errorf("%s for %+v replaced another file", tc.name, *tc.want)
		}
		if !tc.ok && names(t, dst) != "notes.txt" {
			t.Errorf("%s for %+v left %s", tc.name, *tc.want, names(t, dst))
		}
	}
	// A name for one file needs no directory, and still takes only that file.
	one := filepath.Join(t.TempDir(), "copy.txt")
	if err := Unpack(evil(t, tar.Header{Name: "notes.txt", Typeflag: tar.TypeReg, Mode: 0o644}, "x"), one, file); err == nil {
		t.Error("took another file under a new name")
	}
	if err := Unpack(evil(t, tar.Header{Name: "result.txt", Typeflag: tar.TypeReg, Mode: 0o644}, "x"), one, file); err != nil {
		t.Error(err)
	}
}

func TestUnpackKeepsTheOldFileUntilTheNewOneIsComplete(t *testing.T) {
	body := strings.Repeat("new", 4096)
	sent := evil(t, tar.Header{Name: "a.txt", Typeflag: tar.TypeReg, Mode: 0o755}, body).Bytes()
	for _, single := range []bool{false, true} {
		dir := t.TempDir()
		file, dst := filepath.Join(dir, "a.txt"), dir
		if single {
			dst = file
		}
		// Halfway, a new file leaves nothing and an old one stays.
		if err := Unpack(bytes.NewReader(sent[:2000]), dst, nil); err == nil || names(t, dir) != "" {
			t.Fatalf("a part of a new file: %v, %q", err, names(t, dir))
		}
		write(t, file, "old", 0o640)
		os.Chmod(file, 0o640)
		if err := Unpack(bytes.NewReader(sent[:2000]), dst, nil); err == nil || names(t, dir) != "a.txt" {
			t.Fatalf("a part of a known file: %v, %q", err, names(t, dir))
		}
		if b, _ := os.ReadFile(file); string(b) != "old" {
			t.Fatalf("the old file is now %q", b[:min(len(b), 20)])
		}
		if err := Unpack(bytes.NewReader(sent), dst, nil); err != nil || names(t, dir) != "a.txt" {
			t.Fatalf("complete: %v, %q", err, names(t, dir))
		}
		b, _ := os.ReadFile(file)
		if info, _ := os.Stat(file); string(b) != body || info.Mode().Perm() != 0o640 {
			t.Fatalf("%d bytes with %v", len(b), info.Mode())
		}
	}
}

// A link or a file with two names is written in place, as before: the other
// name must show the new content too.
func TestUnpackWritesThroughLinks(t *testing.T) {
	for name, link := range map[string]func(old, new string) error{"symlink": os.Symlink, "hard link": os.Link} {
		dir := t.TempDir()
		target := filepath.Join(dir, "target")
		write(t, target, "old", 0o600)
		if err := link(target, filepath.Join(dir, "a.txt")); err != nil {
			t.Skip(err)
		}
		if err := Unpack(evil(t, tar.Header{Name: "a.txt", Typeflag: tar.TypeReg, Mode: 0o644}, "new"), filepath.Join(dir, "a.txt"), nil); err != nil {
			t.Fatal(name, err)
		}
		if b, _ := os.ReadFile(target); string(b) != "new" {
			t.Errorf("%s: the target holds %q", name, b)
		}
	}
}

func TestUnpackRefusesAReadOnlyFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write to it")
	}
	file := filepath.Join(t.TempDir(), "a.txt")
	write(t, file, "old", 0o400)
	if err := Unpack(evil(t, tar.Header{Name: "a.txt", Typeflag: tar.TypeReg, Mode: 0o644}, "new"), file, nil); err == nil {
		t.Fatal("replaced a read-only file")
	}
}

func TestPackRefusesAFileThatWasReplaced(t *testing.T) {
	dir := t.TempDir()
	file, other := filepath.Join(dir, "a.txt"), filepath.Join(dir, "secret")
	write(t, file, "mine", 0o600)
	write(t, other, "secret", 0o600)
	info, err := os.Lstat(file)
	if err != nil {
		t.Fatal(err)
	}
	if f, err := openSame(hostFiles{}, file, file, info); err != nil {
		t.Fatal(err)
	} else {
		f.Close()
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for name, replace := range map[string]func() error{
		"link": func() error { return os.Symlink("secret", file) },
		"pipe": func() error { return syscall.Mkfifo(file, 0o600) },
	} {
		os.Remove(file)
		if err := replace(); err != nil {
			t.Skip(err)
		}
		for in, p := range map[files]string{hostFiles{}: file, root: "a.txt"} {
			if f, err := openSame(in, p, file, info); err == nil {
				f.Close()
				t.Errorf("%s: opened", name)
			}
		}
	}
}

func TestPackRefusesTheParentDirectory(t *testing.T) {
	if err := Pack(&bytes.Buffer{}, []string{".."}, true); err == nil {
		t.Fatal("packed ..")
	}
}

func TestPackRefusesALinkInADirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "d")
	write(t, filepath.Join(dir, "a/x"), "x", 0o600)
	if err := os.Symlink("a", filepath.Join(dir, "b")); err != nil {
		t.Skip(err)
	}
	if err := Pack(&bytes.Buffer{}, []string{dir}, true); err == nil || !strings.Contains(err.Error(), filepath.Join(dir, "b")) {
		t.Fatalf("got %v", err)
	}
}

// What is already in the destination can lead a copy to a file that nobody
// asked for, even when the link stays inside the destination.
func TestUnpackRefusesLinksAndPipesInTheDestination(t *testing.T) {
	want := &Want{Name: "out", Recursive: true}
	for name, make := range map[string]func(p string) error{
		"link to a file": func(p string) error { return os.Symlink("../notes.txt", p) },
		"dangling link":  func(p string) error { return os.Symlink("../new.txt", p) },
		"pipe":           func(p string) error { return syscall.Mkfifo(p, 0o600) },
	} {
		dst := t.TempDir()
		write(t, filepath.Join(dst, "notes.txt"), "mine", 0o600)
		write(t, filepath.Join(dst, "out/b"), "", 0o600)
		if err := make(filepath.Join(dst, "out/a")); err != nil {
			t.Skip(err)
		}
		if err := Unpack(evil(t, tar.Header{Name: "out/a", Typeflag: tar.TypeReg, Mode: 0o644}, "x"), dst, want); err == nil {
			t.Errorf("%s: written", name)
		}
		if b, _ := os.ReadFile(filepath.Join(dst, "notes.txt")); string(b) != "mine" || names(t, dst) != "notes.txt out" {
			t.Errorf("%s: notes.txt is %q, files %s", name, b, names(t, dst))
		}
	}
	dst := t.TempDir()
	write(t, filepath.Join(dst, "private/a"), "mine", 0o600)
	if err := os.Symlink("private", filepath.Join(dst, "out")); err != nil {
		t.Skip(err)
	}
	for _, kind := range []byte{tar.TypeReg, tar.TypeDir} {
		if err := Unpack(evil(t, tar.Header{Name: "out/a", Typeflag: kind, Mode: 0o755}, ""), dst, want); err == nil {
			t.Error("copied through a link to a directory")
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "private/a")); string(b) != "mine" {
		t.Errorf("private/a is %q", b)
	}
}

func TestUnpackKeepsTheOldFileWhenMoreThanOneComes(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for range 2 {
		tw.WriteHeader(&tar.Header{Name: "a.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: 3})
		tw.Write([]byte("new"))
	}
	tw.Close()
	dir := t.TempDir()
	file := filepath.Join(dir, "a.txt")
	if err := Unpack(bytes.NewReader(buf.Bytes()), file, nil); err == nil || names(t, dir) != "" {
		t.Fatalf("new file: %v, %q", err, names(t, dir))
	}
	write(t, file, "old", 0o600)
	if err := Unpack(bytes.NewReader(buf.Bytes()), file, nil); err == nil || names(t, dir) != "a.txt" {
		t.Fatalf("known file: %v, %q", err, names(t, dir))
	}
	if b, _ := os.ReadFile(file); string(b) != "old" {
		t.Fatalf("the old file is now %q", b)
	}
}

func TestUnpackRefusesAFileThatDoesNotFit(t *testing.T) {
	var buf bytes.Buffer
	tar.NewWriter(&buf).WriteHeader(&tar.Header{Name: "a.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: 1 << 60})
	dir := t.TempDir()
	if err := Unpack(&buf, dir, nil); err == nil || !strings.Contains(err.Error(), "MiB") || names(t, dir) != "" {
		t.Fatalf("%v, %q", err, names(t, dir))
	}
}

func TestUnpackStopsAtTheRoom(t *testing.T) {
	src := t.TempDir()
	write(t, filepath.Join(src, "proj/a.txt"), "12345", 0o644)
	write(t, filepath.Join(src, "proj/b.txt"), "123456", 0o644)
	var buf bytes.Buffer
	if err := Pack(&buf, []string{filepath.Join(src, "proj")}, true); err != nil {
		t.Fatal(err)
	}
	for room, want := range map[int64]string{11: "a.txt b.txt", 10: "a.txt", 4: ""} {
		dir, left := t.TempDir(), room
		err := Unpack(bytes.NewReader(buf.Bytes()), dir, &Want{Name: "proj", Recursive: true, Room: &left})
		if got := names(t, filepath.Join(dir, "proj")); got != want || (err == nil) != (room == 11) {
			t.Errorf("room %d: %q, %v", room, got, err)
		}
		if err == nil && left != 0 {
			t.Errorf("%d bytes left", left)
		}
	}
	// One file to a name, over a file that is there.
	buf.Reset()
	if err := Pack(&buf, []string{filepath.Join(src, "proj/b.txt")}, false); err != nil {
		t.Fatal(err)
	}
	file, left := filepath.Join(t.TempDir(), "old"), int64(5)
	write(t, file, "old", 0o644)
	err := Unpack(&buf, file, &Want{Name: "b.txt", Room: &left})
	if b, _ := os.ReadFile(file); err == nil || string(b) != "old" {
		t.Errorf("%v, %q", err, b)
	}
}

// replaced is a directory in which something else takes a name right after it was
// looked at.
type replaced struct {
	hostFiles
	with func(name string) error
}

func (r replaced) Lstat(name string) (os.FileInfo, error) {
	info, err := os.Lstat(name)
	return info, errors.Join(err, os.Remove(name), r.with(name))
}

func TestWriteFileRefusesANameThatWasReplaced(t *testing.T) {
	notes := filepath.Join(t.TempDir(), "notes.txt")
	write(t, notes, "mine", 0o600)
	for name, with := range map[string]func(string) error{
		"link": func(p string) error { return os.Symlink(notes, p) },
		"pipe": func(p string) error { return syscall.Mkfifo(p, 0o600) },
		"file": func(p string) error { return os.Link(notes, p) },
	} {
		p := filepath.Join(t.TempDir(), "a")
		write(t, p, "old", 0o600)
		done := make(chan error, 1)
		go func() {
			done <- writeFile(replaced{with: with}, p, &tar.Header{Name: "a", Mode: 0o600, Size: 1}, strings.NewReader("x"), nil)
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s: written", name)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the copy waits", name)
		}
		if b, _ := os.ReadFile(notes); string(b) != "mine" {
			t.Errorf("%s: notes.txt is %q", name, b)
		}
	}
}

func TestArchiveByteLimit(t *testing.T) {
	data := evil(t, tar.Header{Name: "file", Mode: 0600}, "abc").Bytes()
	dest := filepath.Join(t.TempDir(), "target")
	write(t, dest, "old", 0600)
	for _, limit := range []int64{512, 1024, int64(len(data)) - 1} {
		err := Unpack(bytes.NewReader(data), dest, &Want{Name: "file", MaxBytes: limit})
		if err == nil {
			t.Fatalf("accepted truncated archive at %d", limit)
		}
		if got, err := os.ReadFile(dest); err != nil || string(got) != "old" {
			t.Fatalf("%q %v", got, err)
		}
	}
	if err := Unpack(bytes.NewReader(data), dest, &Want{Name: "file", MaxBytes: int64(len(data))}); err != nil {
		t.Fatal(err)
	}
}
