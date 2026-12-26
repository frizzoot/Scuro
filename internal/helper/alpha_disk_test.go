package helper

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An unreadable record must not make a present disk look absent to a
// caller using the list to confirm cleanup. Use root's view for this
// fixture so there is no question about disclosing another user's VM.
func TestFollowupUnreadableDiskIsNotConfirmedAbsent(t *testing.T) {
	s := new(Server)
	s.cfg.DiskDir = t.TempDir()
	dir := filepath.Join(s.cfg.DiskDir, "demo")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "disk.raw"), []byte("kept"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "disk.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	rows, err := s.disks(0)
	if err == nil && len(rows) == 0 {
		t.Error("disk.raw exists but the disk list returned an empty success")
	}
}

// The lookup a trial uses to confirm its cleanup tells an absent disk from
// a present one and from one whose record cannot be read. A user other
// than root gets the same answer, no row and no error, for an absent disk,
// another user's disk and an unreadable disk that is not provably theirs.
// Root sees every disk. An unreadable entry of someone else does not fail a
// user's list.
func TestFollowupDiskLookup(t *testing.T) {
	s := new(Server)
	s.cfg.DiskDir = t.TempDir()
	mk := func(name, record string, owner int) {
		dir := filepath.Join(s.cfg.DiskDir, name)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if owner >= 0 {
			if err := writeDiskOwner(dir, owner); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "disk.raw"), []byte("kept"), 0600); err != nil {
			t.Fatal(err)
		}
		if record != "" {
			if err := os.WriteFile(filepath.Join(dir, "disk.json"), []byte(record), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	mk("broken", "{", -1)
	mk("norecord", "", -1)
	mk("brokenmine", "{", 1000)
	mk("norecordmine", "", 1000)
	mk("mine", `{"version":1,"size":4,"owner":1000,"image":"debian"}`, 1000)
	mk("theirs", `{"version":1,"size":4,"owner":2000,"image":"debian"}`, 2000)
	mk("brokentheirs", "{", 2000)
	for _, c := range []struct {
		name       string
		rows       int
		unreadable bool
		root       int // rows root gets
	}{
		{"gone", 0, false, 0},
		{"broken", 0, false, 1},
		{"norecord", 0, false, 1},
		{"brokenmine", 1, true, 1},
		{"norecordmine", 1, true, 1},
		{"mine", 1, false, 1},
		{"theirs", 0, false, 1},
		{"brokentheirs", 0, false, 1},
	} {
		rows, err := s.diskLookup(c.name, 1000)
		if err != nil || len(rows) != c.rows || (c.rows == 1 && rows[0].Unreadable != c.unreadable) {
			t.Errorf("%s: %+v %v", c.name, rows, err)
		}
		if rows, err := s.diskLookup(c.name, 0); err != nil || len(rows) != c.root {
			t.Errorf("%s as root: %+v %v", c.name, rows, err)
		}
	}
	rows, err := s.disks(1000)
	var names []string
	for _, r := range rows {
		names = append(names, r.Name)
	}
	if err != nil || strings.Join(names, " ") != "brokenmine mine norecordmine" {
		t.Errorf("user list: %+v %v", rows, err)
	}
	if rows, err := s.disks(0); err != nil || len(rows) != 7 {
		t.Errorf("root list: %+v %v", rows, err)
	}
}

// A second user's disk answers a user the same way whether it is readable,
// damaged or gone.
func TestFollowupForeignDiskLooksAbsent(t *testing.T) {
	s := new(Server)
	s.cfg.DiskDir = t.TempDir()
	dir := filepath.Join(s.cfg.DiskDir, "shared")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := writeDiskOwner(dir, 2000); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(dir, "disk.json")
	ask := func() string {
		rows, err := s.diskLookup("shared", 1000)
		return fmt.Sprintf("%+v %v", rows, err)
	}
	if err := os.WriteFile(record, []byte(`{"version":1,"size":4,"owner":2000,"image":"debian"}`), 0600); err != nil {
		t.Fatal(err)
	}
	readable := ask()
	if err := os.WriteFile(record, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	damaged := ask()
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	absent := ask()
	if readable != absent || damaged != absent {
		t.Errorf("readable %s, damaged %s, absent %s", readable, damaged, absent)
	}
}
