package cli

import (
	"path/filepath"
	"slices"
	"testing"

	"scuro/internal/alpha1test"
)

func TestReadAlpha1Users(t *testing.T) {
	defer func(old string) { usersFile = old }(usersFile)
	usersFile = filepath.Join(alpha1test.Dir(t, "etc"), "users")
	if got, err := readUsers(); err != nil || !slices.Equal(got, []int{54321, 54322}) {
		t.Errorf("the users are %v (%v)", got, err)
	}
}
