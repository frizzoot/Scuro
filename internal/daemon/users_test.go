package daemon

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestParseUsers(t *testing.T) {
	got, err := ParseUsers([]byte("# who may run scuro\n1001  # bob\n\n1000 # alice\n"))
	if err != nil || !slices.Equal(got, []int{1000, 1001}) {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, bad := range []string{"alice\n", "-1\n", "1000,1001\n", "4294967295\n", "99999999999\n"} {
		if _, err := ParseUsers([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// The list is trusted only when nobody but root can change it, and a change
// applies to the next connection without a restart.
func TestUsersFileIsRootOnlyAndReread(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "users")
	u := &Users{Path: path, Self: 999999}
	if u.Allowed(1000) || !u.Allowed(0) || !u.Allowed(999999) {
		t.Fatal("without a file only root and the daemon may connect")
	}
	if err := os.WriteFile(path, []byte("1000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		if u.Allowed(1000) {
			t.Fatal("a file not owned by root was trusted")
		}
		return
	}
	if !u.Allowed(1000) || u.Allowed(1001) {
		t.Fatal("the file was not read")
	}
	// A rename, as scuro user does, with a later time: picked up at once.
	next := filepath.Join(dir, ".next")
	os.WriteFile(next, []byte("1001\n"), 0o644)
	later := time.Now().Add(time.Second)
	os.Chtimes(next, later, later)
	if err := os.Rename(next, path); err != nil {
		t.Fatal(err)
	}
	if u.Allowed(1000) || !u.Allowed(1001) {
		t.Fatal("the change did not apply")
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if u.Allowed(1001) {
		t.Fatal("a file anyone can change was trusted")
	}
	os.Chmod(path, 0o644)
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	os.Chtimes(path, later.Add(time.Second), later.Add(time.Second))
	if u.Allowed(1001) {
		t.Fatal("a file in a directory anyone can change was trusted")
	}
}
