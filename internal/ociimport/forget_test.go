package ociimport

import (
	"fmt"
	"io/fs"
	"testing"
	"time"
)

// Replacing a file must not walk every earlier entry: an image with many
// files would otherwise take minutes of bookkeeping.
func TestForgetScales(t *testing.T) {
	u := &unpacker{dirMode: map[string]fs.FileMode{}}
	u.st.Metadata = map[string]Entry{}
	const n = 200000
	start := time.Now()
	for i := 0; i < n; i++ {
		rel := fmt.Sprintf("usr/lib/d%d/f%d", i%300, i)
		u.forget(rel)
		u.st.Metadata[rel] = Entry{}
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("%d files took %v", n, d)
	}
}

// A replaced directory still loses everything recorded below it.
func TestForgetDirectory(t *testing.T) {
	u := &unpacker{dirMode: map[string]fs.FileMode{"a": 0o755, "a/b": 0o755, "ab": 0o755}}
	u.st.Metadata = map[string]Entry{"a": {}, "a/b": {}, "a/b/f": {}, "a/f": {}, "ab": {}, "ab/f": {}}
	u.forget("a")
	if len(u.st.Metadata) != 2 || len(u.dirMode) != 1 {
		t.Fatalf("left metadata %v, modes %v", u.st.Metadata, u.dirMode)
	}
	if _, ok := u.st.Metadata["ab/f"]; !ok {
		t.Fatal("a sibling with the same prefix was dropped")
	}
}
