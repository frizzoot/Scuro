package cli

import (
	"path/filepath"
	"slices"
	"testing"

	"scuro/internal/olddata"
)

func TestReadOldUsers(t *testing.T) {
	olddata.Each(t, func(t *testing.T, old olddata.Release) {
		defer func(old string) { usersFile = old }(usersFile)
		usersFile = filepath.Join(old.Dir(t, "etc"), "users")
		if got, err := readUsers(); err != nil || !slices.Equal(got, []int{54321, 54322}) {
			t.Errorf("the users are %v (%v)", got, err)
		}
	})
}
