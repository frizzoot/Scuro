package atomicdir

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func dirWith(t *testing.T, path, text string) {
	t.Helper()
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "f"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func text(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(path, "f"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestExchange(t *testing.T) {
	d := t.TempDir()
	a, b := filepath.Join(d, "a"), filepath.Join(d, "b")
	dirWith(t, a, "one")
	dirWith(t, b, "two")
	if err := Exchange(a, b); err != nil {
		t.Fatal(err)
	}
	if text(t, a) != "two" || text(t, b) != "one" {
		t.Fatal("the directories were not swapped")
	}
	if err := Exchange(a, filepath.Join(d, "none")); !errors.Is(err, syscall.ENOENT) || text(t, a) != "two" {
		t.Fatalf("exchange with a missing directory: %v", err)
	}
}

func TestRenameNoReplace(t *testing.T) {
	d := t.TempDir()
	a, b := filepath.Join(d, "a"), filepath.Join(d, "b")
	dirWith(t, a, "one")
	if err := os.Mkdir(b, 0o700); err != nil {
		t.Fatal(err)
	}
	// An ordinary rename replaces an empty directory.
	if err := RenameNoReplace(a, b); !errors.Is(err, syscall.EEXIST) || text(t, a) != "one" {
		t.Fatalf("an existing directory: %v", err)
	}
	if err := os.Remove(b); err != nil {
		t.Fatal(err)
	}
	if err := RenameNoReplace(a, b); err != nil || text(t, b) != "one" {
		t.Fatalf("a free name: %v", err)
	}
	if _, err := os.Lstat(a); !os.IsNotExist(err) {
		t.Fatalf("the old name is still there: %v", err)
	}
}
