package limits

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteAlpha4(t *testing.T) {
	l := Limits{VCPUs: 12, MemoryMiB: 24576}
	if err := l.Check(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(os.Getenv("SCURO_ALPHA1"), "etc", "limits.json"), l.JSON(), 0o644); err != nil {
		t.Fatal(err)
	}
}
