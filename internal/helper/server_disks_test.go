package helper

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestCreateOwnedReportsInsufficientSpace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scratch.raw")
	err := createOwned(path, os.Getuid(), math.MaxInt64)
	if !errors.Is(err, syscall.ENOSPC) || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "MiB available") {
		t.Fatalf("expected available space and path, got %v", err)
	}
}
