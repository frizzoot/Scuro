package helper

import (
	"os"
	"path/filepath"
	"testing"
)

// A disk whose deletion fails part way keeps its record, so it is still
// listed and never reported as removed.
func TestRemoveEphemeralDiskKeepsTheRecordUntilLast(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "trial")
	if err := os.MkdirAll(filepath.Join(dir, "stuck"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"disk.json", "disk.raw", "stuck/file"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	removeTree = func(path string) error {
		if filepath.Base(path) == "stuck" {
			return os.ErrPermission
		}
		return os.RemoveAll(path)
	}
	t.Cleanup(func() { removeTree = os.RemoveAll })
	if err := removeEphemeralDisk(dir); err == nil {
		t.Fatal("removal reported success")
	}
	if _, err := os.Stat(filepath.Join(dir, "disk.json")); err != nil {
		t.Fatalf("the record went before the disk: %v", err)
	}
	removeTree = os.RemoveAll
	if err := removeEphemeralDisk(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("the disk directory stays: %v", err)
	}
}

// The owner evidence goes after the record, so a disk whose record went but
// whose directory stays is still known to its owner as unreadable.
func TestRemoveEphemeralDiskKeepsTheOwnerUntilLast(t *testing.T) {
	s := new(Server)
	s.cfg.DiskDir = t.TempDir()
	dir := filepath.Join(s.cfg.DiskDir, "trial")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeDiskOwner(dir, 1000); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"disk.json", "disk.raw"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	removeFile = func(path string) error {
		if filepath.Base(path) == diskOwnerFile {
			return os.ErrPermission
		}
		return os.Remove(path)
	}
	t.Cleanup(func() { removeFile = os.Remove })
	if err := removeEphemeralDisk(dir); err == nil {
		t.Fatal("removal reported success")
	}
	if rows, err := s.diskLookup("trial", 1000); err != nil || len(rows) != 1 || !rows[0].Unreadable {
		t.Errorf("owner: %+v %v", rows, err)
	}
	if rows, err := s.diskLookup("trial", 2000); err != nil || len(rows) != 0 {
		t.Errorf("another user: %+v %v", rows, err)
	}
}
