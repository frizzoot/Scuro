package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteAlpha1(t *testing.T) {
	usersFile = filepath.Join(os.Getenv("SCURO_ALPHA1"), "etc", "users")
	if err := os.MkdirAll(filepath.Dir(usersFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeUsers([]int{54321, 54322}); err != nil {
		t.Fatal(err)
	}
}
