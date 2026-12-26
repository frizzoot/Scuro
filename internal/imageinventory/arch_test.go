package imageinventory

import (
	"os"
	"testing"

	"scuro/internal/arch"
)

// The images and backups in these tests are for x86-64. A test for ARM says
// so itself.
func TestMain(m *testing.M) {
	arch.SetHost("amd64")
	os.Exit(m.Run())
}
