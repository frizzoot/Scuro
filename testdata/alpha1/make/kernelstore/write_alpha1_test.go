package kernelstore

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteAlpha1(t *testing.T) {
	s, key := testStore(t)
	out := os.Getenv("SCURO_ALPHA1")
	s.Dir = filepath.Join(out, "helper", "kernels")
	if err := os.MkdirAll(s.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"cpu", "gpu"} {
		for release := range uint64(2) {
			if _, err := s.Install(kind, bytes.NewReader(bundle(t, key, kind, release+1, string(rune('a'+release))))); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.CopyFS(filepath.Join(out, "etc", "kernel-keys"), os.DirFS(s.KeysDir)); err != nil {
		t.Fatal(err)
	}
}
