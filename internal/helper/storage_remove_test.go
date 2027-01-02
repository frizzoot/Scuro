package helper

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/helperipc"
)

// storageFiles lists every file under dir with its content, so a refused
// removal can be shown to have changed nothing.
func storageFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(p)
			out[p] = string(b)
		}
		return nil
	})
	return out
}

func sameFiles(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// diskFixture makes the disk "box" in one of the states a removal can meet.
func diskFixture(t *testing.T, s *Server, state string) {
	t.Helper()
	dir := s.diskDir("box")
	if state == "absent" {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "disk.raw"), []byte("data"), 0o600)
	owner := "1000\n"
	switch state {
	case "unreadable, bad owner evidence":
		owner = "x\n"
	case "unreadable, no owner evidence":
		owner = ""
	}
	if owner != "" {
		os.WriteFile(filepath.Join(dir, diskOwnerFile), []byte(owner), 0o600)
	}
	switch state {
	case "readable", "running":
		writeJSON(t, filepath.Join(dir, "disk.json"), diskMeta{Version: 1, Owner: 1000, Image: "img", Size: 4})
	case "malformed record", "unreadable, bad owner evidence", "unreadable, no owner evidence":
		os.WriteFile(filepath.Join(dir, "disk.json"), []byte("{not json"), 0o600)
	case "missing record":
	default:
		t.Fatalf("unknown state %q", state)
	}
	if state == "running" {
		s.vms["box"] = &running{}
	}
}

func diskRemove(s *Server, uid int) helperipc.Response {
	return s.Do(helperipc.Request{Op: helperipc.OpDiskRemove, Name: "box", Owner: uid})
}

// Another user gets the same answer for every disk they may not know
// about, and the answer names no path, owner or reason.
func TestDiskRemoveHidesOtherUsersDisks(t *testing.T) {
	states := []string{"absent", "readable", "running", "malformed record", "missing record", "unreadable, bad owner evidence", "unreadable, no owner evidence"}
	var want string
	for _, state := range states {
		s := testServer(t)
		s.cfg.DiskDir = t.TempDir()
		diskFixture(t, s, state)
		before := storageFiles(t, s.cfg.DiskDir)
		r := diskRemove(s, 1001)
		if r.Error == "" {
			t.Fatalf("%s: another user removed the disk", state)
		}
		if want == "" {
			want = r.Error
		}
		if r.Error != want {
			t.Errorf("%s: %q, want the same answer as an absent disk %q", state, r.Error, want)
		}
		for _, leak := range []string{s.cfg.DiskDir, "1000", "running", "record", "json"} {
			if strings.Contains(r.Error, leak) {
				t.Errorf("%s: answer names %q: %q", state, leak, r.Error)
			}
		}
		if !sameFiles(before, storageFiles(t, s.cfg.DiskDir)) {
			t.Errorf("%s: a refused removal changed files", state)
		}
	}
	if !strings.Contains(want, "no disk is available to remove") {
		t.Errorf("answer %q", want)
	}
}

// A disk whose record cannot be read is kept, and its owner and root are
// told why. The owner evidence is never authority to delete it.
func TestDiskRemoveKeepsUnreadable(t *testing.T) {
	for _, state := range []string{"malformed record", "missing record"} {
		for _, uid := range []int{1000, 0} {
			s := testServer(t)
			s.cfg.DiskDir = t.TempDir()
			diskFixture(t, s, state)
			before := storageFiles(t, s.cfg.DiskDir)
			r := diskRemove(s, uid)
			if !strings.Contains(r.Error, "cannot be read, so its files were kept") {
				t.Errorf("%s as %d: %q", state, uid, r.Error)
			}
			if !sameFiles(before, storageFiles(t, s.cfg.DiskDir)) {
				t.Errorf("%s as %d: files changed", state, uid)
			}
		}
	}
	// Evidence that does not name the caller tells only root.
	s := testServer(t)
	s.cfg.DiskDir = t.TempDir()
	diskFixture(t, s, "unreadable, bad owner evidence")
	if r := diskRemove(s, 0); !strings.Contains(r.Error, "kept") {
		t.Errorf("root: %q", r.Error)
	}
}

// The owner and root still meet the running check, and remove a readable
// disk once it passes.
func TestDiskRemoveOwner(t *testing.T) {
	for _, uid := range []int{1000, 0} {
		s := testServer(t)
		s.cfg.DiskDir = t.TempDir()
		diskFixture(t, s, "running")
		if r := diskRemove(s, uid); !strings.Contains(r.Error, "running") {
			t.Errorf("running as %d: %q", uid, r.Error)
		}
		delete(s.vms, "box")
		if r := diskRemove(s, uid); r.Error != "" {
			t.Fatalf("as %d: %s", uid, r.Error)
		}
		if _, err := os.Lstat(s.diskDir("box")); !os.IsNotExist(err) {
			t.Errorf("as %d: disk still there", uid)
		}
	}
}

// vaultFixture makes the vault "box" in one of the states a removal can
// meet.
func vaultFixture(t *testing.T, s *Server, state string) {
	t.Helper()
	entry := filepath.Join(s.cfg.VaultDir, "box")
	switch state {
	case "absent":
		return
	case "restoring":
		s.vaultBusy = map[string]bool{"box": true}
		return
	case "offline storage":
		os.WriteFile(entry, []byte("{not a location"), 0o600)
		return
	}
	if err := os.MkdirAll(filepath.Join(entry, "tpm"), 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(entry, "vault.raw"), []byte("data"), 0o600)
	os.WriteFile(filepath.Join(entry, "tpm", "state"), []byte("key"), 0o600)
	switch state {
	case "readable", "running", "busy":
		writeJSON(t, filepath.Join(entry, "vault.json"), vaultMeta{ID: "VaultOne", Version: 1, Owner: 1000, MiB: 16, Sealed: true})
	case "malformed record":
		os.WriteFile(filepath.Join(entry, "vault.json"), []byte("{not json"), 0o600)
	case "missing record":
	default:
		t.Fatalf("unknown state %q", state)
	}
	switch state {
	case "running":
		s.vms["box"] = &running{}
	case "busy":
		s.vaultBusy = map[string]bool{"box": true}
	}
}

func vaultRemove(s *Server, uid int, id string) helperipc.Response {
	return s.Do(helperipc.Request{Op: helperipc.OpVaultRemove, Name: "box", Owner: uid, ExpectedVaultID: id})
}

// Another user gets the same answer for every vault they may not know
// about, and nothing is removed, location records included.
func TestVaultRemoveHidesOtherUsersVaults(t *testing.T) {
	states := []string{"absent", "readable", "running", "busy", "restoring", "malformed record", "missing record", "offline storage"}
	var want string
	for _, state := range states {
		for _, id := range []string{"", "VaultOne"} {
			s := testServer(t)
			s.cfg.VaultDir = t.TempDir()
			vaultFixture(t, s, state)
			before := storageFiles(t, s.cfg.VaultDir)
			r := vaultRemove(s, 1001, id)
			if r.Error == "" {
				t.Fatalf("%s: another user removed the vault", state)
			}
			if want == "" {
				want = r.Error
			}
			if r.Error != want {
				t.Errorf("%s: %q, want the same answer as an absent vault %q", state, r.Error, want)
			}
			if !sameFiles(before, storageFiles(t, s.cfg.VaultDir)) {
				t.Errorf("%s: a refused removal changed files", state)
			}
		}
	}
	if !strings.Contains(want, "no vault is available to remove") {
		t.Errorf("answer %q", want)
	}
}

// Root is told why a vault it cannot remove was kept.
func TestVaultRemoveRootDiagnostics(t *testing.T) {
	for state, want := range map[string]string{
		"malformed record": "cannot be read, so its files were kept",
		"missing record":   "cannot be read, so its files were kept",
		"offline storage":  "storage location",
		"restoring":        "in progress",
		"busy":             "in progress",
		"running":          "running",
	} {
		s := testServer(t)
		s.cfg.VaultDir = t.TempDir()
		vaultFixture(t, s, state)
		before := storageFiles(t, s.cfg.VaultDir)
		if r := vaultRemove(s, 0, ""); !strings.Contains(r.Error, want) {
			t.Errorf("%s: %q, want %q", state, r.Error, want)
		}
		if !sameFiles(before, storageFiles(t, s.cfg.VaultDir)) {
			t.Errorf("%s: files changed", state)
		}
	}
}

// The owner is told about running, busy and a different vault, and
// removes the vault once every check passes.
func TestVaultRemoveOwner(t *testing.T) {
	for state, want := range map[string]string{"running": "running", "busy": "in progress", "malformed record": "", "readable": ""} {
		s := testServer(t)
		s.cfg.VaultDir = t.TempDir()
		vaultFixture(t, s, state)
		r := vaultRemove(s, 1000, "")
		if state == "malformed record" {
			// No record names the owner of a damaged vault.
			if !strings.Contains(r.Error, "no vault is available") {
				t.Errorf("%s: %q", state, r.Error)
			}
			continue
		}
		if want != "" && !strings.Contains(r.Error, want) {
			t.Errorf("%s: %q, want %q", state, r.Error, want)
		}
	}
	s := testServer(t)
	s.cfg.VaultDir = t.TempDir()
	vaultFixture(t, s, "readable")
	if r := vaultRemove(s, 1000, "AnotherVault"); !strings.Contains(r.Error, "different from the one selected") {
		t.Errorf("stale id: %q", r.Error)
	}
	if r := vaultRemove(s, 1000, "VaultOne"); r.Error != "" {
		t.Fatal(r.Error)
	}
	if _, err := os.Lstat(filepath.Join(s.cfg.VaultDir, "box")); !os.IsNotExist(err) {
		t.Error("vault still there")
	}
}

// A disk listing names only entries that can be disks, and a record whose
// image is not an image name is unreadable, so no control character from
// the disk directory reaches a terminal.
func TestDiskListRefusesControlCharacters(t *testing.T) {
	s := testServer(t)
	s.cfg.DiskDir = t.TempDir()
	osc := "\x1b]52;c;ZGVubmVk\x07"
	bad := filepath.Join(s.cfg.DiskDir, "box"+osc)
	if err := os.Mkdir(bad, 0o700); err != nil {
		t.Fatal(err)
	}
	writeJSON(t, filepath.Join(bad, "disk.json"), diskMeta{Version: 1, Owner: 1000, Image: "img", Size: 4})
	diskFixture(t, s, "readable")
	writeJSON(t, filepath.Join(s.diskDir("box"), "disk.json"), diskMeta{Version: 1, Owner: 1000, Image: "img" + osc, Size: 4})
	for _, uid := range []int{1000, 0} {
		l, err := s.disks(uid)
		if err != nil {
			t.Fatal(err)
		}
		if len(l) != 1 || l[0].Name != "box" || !l[0].Unreadable || l[0].Image != "" {
			t.Errorf("as %d: %+v", uid, l)
		}
	}
	if l, _ := s.diskLookup("box", 1000); len(l) != 1 || !l[0].Unreadable {
		t.Errorf("lookup: %+v", l)
	}
}

// A removal bound to a disk ID deletes that disk only: not another one with
// the name, not one without an ID, and it tells another user nothing.
func TestDiskRemoveBoundToTheID(t *testing.T) {
	remove := func(s *Server, uid int, id string) helperipc.Response {
		return s.Do(helperipc.Request{Op: helperipc.OpDiskRemove, Name: "box", Owner: uid, ExpectedDiskID: id})
	}
	for _, have := range []string{"DiskTwo", ""} {
		s := testServer(t)
		s.cfg.DiskDir = t.TempDir()
		diskFixture(t, s, "readable")
		writeJSON(t, filepath.Join(s.diskDir("box"), "disk.json"), diskMeta{Version: 1, ID: have, Owner: 1000, Image: "img", Size: 4})
		before := storageFiles(t, s.cfg.DiskDir)
		for _, uid := range []int{1000, 0} {
			if r := remove(s, uid, "DiskOne"); !strings.Contains(r.Error, "different from the one selected") {
				t.Errorf("disk ID %q, uid %d: %q", have, uid, r.Error)
			}
		}
		if r := remove(s, 1001, "DiskOne"); r.Error != errNoDiskToRemove.Error() {
			t.Errorf("another user: %q", r.Error)
		}
		if !sameFiles(before, storageFiles(t, s.cfg.DiskDir)) {
			t.Fatal("a refused removal changed files")
		}
		for _, l := range [][]helperipc.DiskInfo{
			s.Do(helperipc.Request{Op: helperipc.OpDisks, Owner: 1000}).Disks,
			s.Do(helperipc.Request{Op: helperipc.OpDisks, Owner: 1000, Name: "box"}).Disks,
		} {
			if len(l) != 1 || l[0].ID != have {
				t.Errorf("listed %+v, want the ID %q", l, have)
			}
		}
		if have == "" {
			continue
		}
		s.vms["box"] = &running{}
		if r := remove(s, 1000, have); !strings.Contains(r.Error, "is running") {
			t.Errorf("running VM: %q", r.Error)
		}
		delete(s.vms, "box")
		if r := remove(s, 1000, have); r.Error != "" {
			t.Errorf("the reviewed disk: %q", r.Error)
		}
		if _, err := os.Lstat(s.diskDir("box")); !os.IsNotExist(err) {
			t.Error("the disk is still there")
		}
	}
}
