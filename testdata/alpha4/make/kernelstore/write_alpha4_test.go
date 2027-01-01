package kernelstore

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// The CPU kernel of a host with 64-bit ARM.
func TestWriteAlpha4(t *testing.T) {
	s, key := testStore(t)
	out := filepath.Join(os.Getenv("SCURO_ALPHA1"), "arm64")
	s.Dir, s.arch = filepath.Join(out, "helper", "kernels"), arm64
	if err := os.MkdirAll(s.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	_, config, _ := buildFixture(t, "cpu", "6.18.71-scuro-cpu", "")
	text, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, append([]byte("#\n# Automatically generated file; DO NOT EDIT.\n# Linux/arm64 6.18.71 Kernel Configuration\n#\n"), text...), 0o644); err != nil {
		t.Fatal(err)
	}
	kernel := filepath.Join(t.TempDir(), "vmlinuz")
	if err := os.WriteFile(kernel, armImage(t, armMagic, armBanner, 5000, 1<<16), 0o644); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := Pack(&b, "cpu", kernel, config, "", 1, key); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Install("cpu", &b); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(filepath.Join(out, "etc", "kernel-keys"), os.DirFS(s.KeysDir)); err != nil {
		t.Fatal(err)
	}
}
