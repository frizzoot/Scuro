package ociimport

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
)

func FuzzArchivePath(f *testing.F) {
	for _, s := range []string{"/etc/passwd", "../outside", "a/.wh...", "a//b", ".", "a/../../escape", "\x00"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		u := unpacker{lim: DefaultLimits}
		rel, err := u.clean(name)
		if err != nil {
			return
		}
		if path.IsAbs(rel) || strings.ContainsRune(rel, 0) {
			t.Fatalf("unsafe accepted path %q", rel)
		}
		for _, p := range strings.Split(rel, "/") {
			if p == ".." {
				t.Fatal("parent traversal accepted")
			}
		}
		again, err := u.clean(rel)
		if err != nil || again != rel {
			t.Fatal("path normalization is not idempotent")
		}
	})
}

func FuzzArchiveContainment(f *testing.F) {
	f.Add([]byte("not a tar"))
	f.Add(archiveSeed())
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 128<<10 {
			t.Skip()
		}
		parent := t.TempDir()
		archive := filepath.Join(parent, "image.tar")
		dest := filepath.Join(parent, "root")
		marker := filepath.Join(parent, "outside")
		if err := os.WriteFile(archive, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(dest, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(marker, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		limits := Limits{MaxLayers: 4, MaxEntries: 64, MaxBytes: 64 << 10, MaxFileBytes: 16 << 10, MaxPathLen: 512}
		if img, err := Open(archive, limits); err == nil {
			img.Unpack(dest, limits)
		}
		got, err := os.ReadFile(marker)
		if err != nil || string(got) != "keep" {
			t.Fatal("archive modified extraction sibling")
		}
		// Restore staging search bits for deterministic unprivileged cleanup.
		filepath.WalkDir(dest, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				os.Chmod(p, 0o700)
			}
			return nil
		})
	})
}

func archiveSeed() []byte {
	var layer bytes.Buffer
	tw := tar.NewWriter(&layer)
	for _, h := range []*tar.Header{{Name: "data/", Typeflag: tar.TypeDir, Mode: 0o700, Uid: 1234, Gid: 2345}, {Name: "data/file", Typeflag: tar.TypeReg, Mode: 0o600, Uid: 1234, Gid: 2345, Size: 4}, {Name: "link", Typeflag: tar.TypeSymlink, Linkname: "../outside"}} {
		tw.WriteHeader(h)
		if h.Size > 0 {
			tw.Write([]byte("seed"))
		}
	}
	tw.Close()
	sum := sha256.Sum256(layer.Bytes())
	cfg, _ := json.Marshal(map[string]any{"architecture": "amd64", "os": "linux", "rootfs": map[string]any{"type": "layers", "diff_ids": []string{"sha256:" + hex.EncodeToString(sum[:])}}})
	var archive bytes.Buffer
	aw := tar.NewWriter(&archive)
	for _, entry := range []struct {
		name string
		data []byte
	}{{"config.json", cfg}, {"manifest.json", []byte(`[{"Config":"config.json","Layers":["layer.tar"]}]`)}, {"layer.tar", layer.Bytes()}} {
		aw.WriteHeader(&tar.Header{Name: entry.name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(entry.data))})
		aw.Write(entry.data)
	}
	aw.Close()
	return archive.Bytes()
}

// Rebuild the layer checksum for each mutation so ownership, links and whiteout
// parsing are reached instead of every mutation stopping at an archive digest.
func FuzzLayerMetadata(f *testing.F) {
	for _, name := range []string{"file", ".wh...", ".wh.lower", "pivot/.wh.outside", "../outside"} {
		f.Add(name, "../outside", int64(1234), int64(2345), uint32(0o4755), uint8(0))
	}
	f.Fuzz(func(t *testing.T, name, link string, uid, gid int64, mode uint32, kind uint8) {
		if len(name) > 512 || len(link) > 512 {
			t.Skip()
		}
		flags := []byte{tar.TypeReg, tar.TypeDir, tar.TypeSymlink, tar.TypeLink}
		var layer bytes.Buffer
		tw := tar.NewWriter(&layer)
		h := &tar.Header{Name: name, Linkname: link, Uid: int(uid), Gid: int(gid), Mode: int64(mode), Typeflag: flags[kind%4]}
		if err := tw.WriteHeader(h); err != nil {
			return
		}
		if err := tw.Close(); err != nil {
			return
		}
		parent := t.TempDir()
		root := filepath.Join(parent, "root")
		outside := filepath.Join(parent, "outside")
		if err := os.Mkdir(root, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("..", filepath.Join(root, "pivot")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "lower"), []byte("lower"), 0o600); err != nil {
			t.Fatal(err)
		}
		u := unpacker{root: root, lim: Limits{MaxLayers: 1, MaxEntries: 16, MaxBytes: 16384, MaxFileBytes: 8192, MaxPathLen: 512}, dirMode: map[string]os.FileMode{}}
		u.st.Metadata = map[string]Entry{".": {Mode: 0o700}}
		sum := sha256.Sum256(layer.Bytes())
		diff := "sha256:" + hex.EncodeToString(sum[:])
		if err := u.layer(bytes.NewReader(layer.Bytes()), diff, true); err == nil {
			u.entries = 0
			u.payloadBytes = 0
			u.layer(bytes.NewReader(layer.Bytes()), diff, false)
		}
		got, err := os.ReadFile(outside)
		if err != nil || string(got) != "keep" {
			t.Fatal("layer modified extraction sibling")
		}
		for _, m := range u.st.Metadata {
			if m.UID < 0 || m.GID < 0 || uint64(m.UID) >= 1<<32-1 || uint64(m.GID) >= 1<<32-1 {
				t.Fatal("invalid ownership accepted")
			}
			if m.Mode&(os.ModeSetuid|os.ModeSetgid) != 0 {
				t.Fatal("privilege mode accepted")
			}
		}
	})
}
