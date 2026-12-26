package digest

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Published FIPS 180-4 / NIST example vectors.
var vectors = []struct{ in, hex string }{
	{"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
	{"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
	{"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
}

func TestFileHex(t *testing.T) {
	dir := t.TempDir()
	for i, v := range vectors {
		p := filepath.Join(dir, string(rune('a'+i)))
		if err := os.WriteFile(p, []byte(v.in), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := FileHex(p)
		if err != nil || got != v.hex {
			t.Fatalf("FileHex(%q) = %q, %v; want %q", v.in, got, err, v.hex)
		}
		raw, err := File(p)
		if err != nil || len(raw) != 32 {
			t.Fatal(err)
		}
		if h := fmt.Sprintf("%x", raw); h != v.hex {
			t.Fatal("hex mismatch")
		}
	}
}

func TestFileMissing(t *testing.T) {
	if _, err := FileHex(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Fatal("want error")
	}
}
