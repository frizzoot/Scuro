package helper

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

func TestKernelFactCacheAndInvalidation(t *testing.T) {
	s := testServer(t)
	p := filepath.Join(t.TempDir(), "vmlinuz")
	first := []byte("kernel-bytes-v1")
	if err := os.WriteFile(p, first, 0o644); err != nil {
		t.Fatal(err)
	}
	sum1, _, err := s.kernelFact(p)
	if err != nil {
		t.Fatal(err)
	}
	if sum1 != sha256.Sum256(first) {
		t.Fatalf("first digest mismatch: got %x", sum1)
	}

	// Second call hits the cache and returns the same digest.
	sum2, _, err := s.kernelFact(p)
	if err != nil || sum2 != sum1 {
		t.Fatalf("cached call: %x %v", sum2, err)
	}

	// Replacing the file changes inode/size/ctime and must invalidate the cache.
	second := []byte("kernel-bytes-v2-different-len")
	tmp := p + ".new"
	if err := os.WriteFile(tmp, second, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, p); err != nil {
		t.Fatal(err)
	}
	sum3, _, err := s.kernelFact(p)
	if err != nil {
		t.Fatal(err)
	}
	if sum3 != sha256.Sum256(second) {
		t.Fatalf("replaced kernel digest mismatch: got %x", sum3)
	}
}
