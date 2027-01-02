package filecopy

import (
	"archive/tar"
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// archiveOf makes an archive of what a fuzzer writes: lines with a type, a size
// and a name. The fuzzer then finds new names and orders, not only wrong checksums.
func archiveOf(script []byte) []byte {
	var out bytes.Buffer
	w := tar.NewWriter(&out)
	for _, line := range bytes.Split(script, []byte("\n")) {
		if len(line) < 3 {
			continue
		}
		h := &tar.Header{Format: tar.FormatPAX, Typeflag: line[0], Name: string(line[2:]), Mode: 0o7777, ModTime: time.Unix(0, 0)}
		switch line[0] {
		case tar.TypeReg:
			h.Size = int64(line[1])
		case tar.TypeSymlink, tar.TypeLink:
			h.Linkname = "../outside"
		}
		if w.WriteHeader(h) == nil {
			w.Write(bytes.Repeat([]byte{'x'}, int(h.Size)))
		}
	}
	w.Close()
	return out.Bytes()
}

// What a VM sends stays inside the directory that the person named, and nothing in
// it is more than a plain file or a directory.
func FuzzUnpack(f *testing.F) {
	f.Add([]byte("0\x04want/a\n5\x00want/b\n0\x04want/b/c\n0\x08want/a"), true, int64(100))
	f.Add([]byte("0\x04want"), false, int64(3))
	f.Add([]byte("0\x04want/link/a\n2\x00want/new\n0\x04want/new/a"), true, int64(100))
	f.Add([]byte("0\x04../outside/a\n0\x04/etc/x\n0\x04want/../../a"), true, int64(100))
	f.Add([]byte("0\x04want/pipe\n0\x04want/twice\n5\x00want/twice/a"), true, int64(100))
	f.Fuzz(func(t *testing.T, script []byte, recursive bool, room int64) {
		if len(script) > 4<<10 || room < 0 {
			t.Skip()
		}
		parent := t.TempDir()
		outside, dest := filepath.Join(parent, "outside"), filepath.Join(parent, "dest")
		for _, dir := range []string{outside, filepath.Join(dest, "want")} {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		keep := filepath.Join(outside, "keep")
		if err := os.WriteFile(keep, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		for name, to := range map[string]string{"link": "../../outside", "file": "../../outside/keep"} {
			if err := os.Symlink(to, filepath.Join(dest, "want", name)); err != nil {
				t.Fatal(err)
			}
		}
		if err := syscall.Mkfifo(filepath.Join(dest, "want", "pipe"), 0o600); err != nil {
			t.Fatal(err)
		}
		// A file with two names is written in place, so both names show it.
		if err := os.Link(keep, filepath.Join(dest, "want", "twice")); err != nil {
			t.Fatal(err)
		}
		left := room
		_ = Unpack(bytes.NewReader(archiveOf(script)), dest, &Want{Name: "want", Recursive: recursive, Room: &left, MaxBytes: StreamLimit(room, recursive)})
		if left < 0 || left > room {
			t.Fatalf("%d of %d bytes are left", left, room)
		}
		inside, err := os.ReadDir(outside)
		if err != nil || len(inside) != 1 || inside[0].Name() != "keep" {
			t.Fatalf("the directory outside has %v (%v)", inside, err)
		}
		if around, err := os.ReadDir(parent); err != nil || len(around) != 2 {
			t.Fatalf("the directory above has %v (%v)", around, err)
		}
		if err := filepath.WalkDir(dest, func(path string, e fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := e.Info()
			if err != nil {
				return err
			}
			name := strings.TrimPrefix(path, dest+"/")
			switch name {
			case "want/link", "want/file":
				if info.Mode().Type() != fs.ModeSymlink {
					t.Errorf("%s was replaced", name)
				}
				return nil
			case "want/pipe":
				if info.Mode().Type() != fs.ModeNamedPipe {
					t.Errorf("%s was replaced", name)
				}
				return nil
			}
			if path != dest && name != "want" && !strings.HasPrefix(name, "want/") {
				t.Errorf("%s was not asked for", name)
			}
			if !info.IsDir() && !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 || info.Mode()&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 {
				t.Errorf("%s has the mode %v", name, info.Mode())
			}
			if strings.HasPrefix(e.Name(), ".scuro-") && !bytes.Contains(script, []byte(".scuro-")) {
				t.Errorf("%s was left behind", name)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
}
