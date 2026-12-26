package helper

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHandedCardsCountsOnlyPlainMarkedFiles(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "0000_01_00.0"), nil, 0o600)
	os.Symlink("/etc/passwd", filepath.Join(dir, "0000_02_00.0"))
	os.Mkdir(filepath.Join(dir, "0000_03_00.0"), 0o755)
	h := handedCards{dir: dir}
	got := h.Of([]string{"0000:01:00.0", "0000:02:00.0", "0000:03:00.0", "0000:04:00.0", "../x"})
	if len(got) != 1 || got[0] != "0000:01:00.0" {
		t.Fatalf("Of = %v, want only 0000:01:00.0", got)
	}
	if (handedCards{}).Of([]string{"0000:01:00.0"}) != nil {
		t.Fatal("no directory still reported a card")
	}
	os.Chmod(dir, 0o777)
	if h.Of([]string{"0000:01:00.0"}) != nil {
		t.Fatal("a world-writable directory was trusted")
	}
}
