package secret

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestBufferLifecycle(t *testing.T) {
	b, err := New(32)
	if err != nil {
		t.Fatal(err)
	}
	for i := range b.Bytes() {
		b.Bytes()[i] = 0xAB
	}
	mem := b.Bytes()
	b.Destroy()
	if b.Len() != 0 || b.Bytes() != nil {
		t.Fatal("buffer not cleared")
	}
	_ = mem     // mapping is released; do not touch it
	b.Destroy() // idempotent
	if _, err := New(0); err == nil {
		t.Fatal("zero size accepted")
	}
}

func TestFromBytesWipesSource(t *testing.T) {
	src := []byte("topsecret")
	b, err := FromBytes(src)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Destroy()
	if !bytes.Equal(b.Bytes(), []byte("topsecret")) {
		t.Fatal("copy wrong")
	}
	if !bytes.Equal(src, make([]byte, len(src))) {
		t.Fatal("source not wiped")
	}
}

func TestReadFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k")
	os.WriteFile(p, []byte("abc\n"), 0o600)
	b, err := ReadFile(p, 16)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Destroy()
	if string(b.Bytes()) != "abc\n" {
		t.Fatalf("got %q", b.Bytes())
	}
	if _, err := ReadFile(p, 2); err == nil {
		t.Fatal("size limit ignored")
	}
}

func TestWipe(t *testing.T) {
	x := []byte{1, 2, 3}
	Wipe(x)
	if !bytes.Equal(x, []byte{0, 0, 0}) {
		t.Fatal("not wiped")
	}
}

// A pipe has no size, and a file of the kernel says 4096 and gives fewer bytes.
func TestReadFileRefusesAnotherSizeThanStated(t *testing.T) {
	for _, p := range []string{"/proc/self/status", "/sys/kernel/mm/transparent_hugepage/enabled"} {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if b, err := ReadFile(p, 1<<20); err == nil {
			t.Errorf("%s: read %d bytes", p, b.Len())
		}
	}
}
