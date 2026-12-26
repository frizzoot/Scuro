package cli

import (
	"strings"
	"testing"
)

func TestImportRefusesADiskThatCannotFit(t *testing.T) {
	err := importFits("big", "", 1<<60) // an exabyte
	if err == nil || !strings.Contains(err.Error(), "not enough room on this host") || !strings.Contains(err.Error(), "the import of big") {
		t.Fatalf("err = %v", err)
	}
	if err := importFits("tiny", "", 1<<20); err != nil {
		t.Fatalf("a 1 MiB disk was refused: %v", err)
	}
}
