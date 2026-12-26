package imagepublish

import (
	"archive/tar"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func FuzzPublicationBundle(f *testing.F) {
	var seed bytes.Buffer
	tw := tar.NewWriter(&seed)
	for _, name := range []string{"manifest.json", "manifest.sig", "vmlinuz", "root.raw"} {
		tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Size: 4})
		tw.Write([]byte("seed"))
	}
	tw.Close()
	f.Add(seed.Bytes())
	f.Add([]byte("invalid"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			t.Skip()
		}
		parent := t.TempDir()
		outside := filepath.Join(parent, "outside")
		if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		p := Publisher{ImagesDir: filepath.Join(parent, "images"), Name: "demo", Validate: func(string, string) (uint64, error) { return 0, errors.New("no signature authority in fuzz target") }, Minimum: func() (uint64, error) { return 0, nil }, RaiseMinimum: func(uint64) error { return nil }}
		committed, err := p.Publish(bytes.NewReader(data))
		if committed || err == nil {
			t.Fatal("published without verification")
		}
		got, err := os.ReadFile(outside)
		if err != nil || string(got) != "keep" {
			t.Fatal("bundle changed its root sibling")
		}
		if _, err := os.Lstat(filepath.Join(p.ImagesDir, p.Name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("unverified image became selectable")
		}
	})
}
