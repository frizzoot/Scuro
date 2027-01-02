package helper

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/helperipc"
)

// accessFixture is vaultFixture plus the states that show and backup can
// meet: storage marked offline at startup and a VM cgroup that still holds
// processes.
func accessFixture(t *testing.T, s *Server, state string) {
	t.Helper()
	switch state {
	case "offline at startup":
		vaultFixture(t, s, "readable")
		s.offlineVaults = map[string]bool{"box": true}
	case "populated cgroup":
		vaultFixture(t, s, "readable")
		cg := filepath.Join(s.cgParent, "vm-box")
		if err := os.MkdirAll(cg, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cg, "cgroup.events"), []byte("populated 1\nfrozen 0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	default:
		vaultFixture(t, s, state)
	}
}

var accessStates = []string{"absent", "readable", "running", "busy", "restoring", "malformed record", "missing record", "offline storage", "offline at startup", "populated cgroup"}

func vaultShow(s *Server, uid int) helperipc.Response {
	return s.Do(helperipc.Request{Op: helperipc.OpVaultShow, Name: "box", Owner: uid})
}

// Another account gets one answer for show and one for backup, whatever
// state the vault is in, the same as for no vault. Nothing is shown,
// reserved or changed.
func TestVaultShowAndBackupHideOtherUsersVaults(t *testing.T) {
	want := helperipc.ErrNoVault.Error()
	for _, state := range accessStates {
		s := testServer(t)
		s.cfg.VaultDir = t.TempDir()
		accessFixture(t, s, state)
		before := storageFiles(t, s.cfg.VaultDir)
		busy := maps.Clone(s.vaultBusy)

		r := vaultShow(s, 1001)
		if r.Error != want || len(r.Vaults) != 0 {
			t.Errorf("%s: show answered %q with %d vaults, want %q", state, r.Error, len(r.Vaults), want)
		}
		release, err := s.claimVaultOperation("box", 1001, false)
		if err == nil {
			release()
			t.Errorf("%s: another user claimed a backup", state)
		} else if err.Error() != want {
			t.Errorf("%s: backup answered %q, want %q", state, err, want)
		}
		if !maps.Equal(busy, s.vaultBusy) {
			t.Errorf("%s: a refused backup changed the reservations: %v", state, s.vaultBusy)
		}
		if !sameFiles(before, storageFiles(t, s.cfg.VaultDir)) {
			t.Errorf("%s: a refused request changed files", state)
		}
	}
}

// The owner and root see a readable vault, and meet the checks that come
// after access: running, cgroup, busy. Root is also told why a vault it
// cannot use is unavailable.
func TestVaultShowAndBackupForOwnerAndRoot(t *testing.T) {
	for _, uid := range []int{1000, 0} {
		s := testServer(t)
		s.cfg.VaultDir = t.TempDir()
		accessFixture(t, s, "readable")
		if r := vaultShow(s, uid); r.Error != "" || len(r.Vaults) != 1 || r.Vaults[0].Name != "box" {
			t.Errorf("show as %d: %+v", uid, r)
		}
		release, err := s.claimVaultOperation("box", uid, false)
		if err != nil {
			t.Fatalf("backup as %d: %v", uid, err)
		}
		if !s.vaultBusy["box"] {
			t.Errorf("backup as %d: not reserved", uid)
		}
		release()
	}
	for state, want := range map[string]string{
		"running":          "stop the VM",
		"busy":             "already in progress",
		"populated cgroup": "cgroup",
	} {
		for _, uid := range []int{1000, 0} {
			s := testServer(t)
			s.cfg.VaultDir = t.TempDir()
			accessFixture(t, s, state)
			if _, err := s.claimVaultOperation("box", uid, false); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s as %d: %v, want %q", state, uid, err, want)
			}
		}
	}
	for state, want := range map[string]string{
		"offline at startup": "unavailable at startup",
		"offline storage":    "storage location",
		"malformed record":   "missing or cannot be read",
		"missing record":     "missing or cannot be read",
		"absent":             "missing or cannot be read",
	} {
		s := testServer(t)
		s.cfg.VaultDir = t.TempDir()
		accessFixture(t, s, state)
		if r := vaultShow(s, 0); !strings.Contains(r.Error, want) {
			t.Errorf("root show %s: %q, want %q", state, r.Error, want)
		}
		if _, err := s.claimVaultOperation("box", 0, false); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("root backup %s: %v, want %q", state, err, want)
		}
	}
}

// A restore over another account's vault gets that one answer too. A name with
// no vault stays open to everyone, and the owner and root get the reason.
func TestVaultRestoreHidesOtherUsersVaults(t *testing.T) {
	for _, state := range accessStates {
		s := testServer(t)
		s.cfg.VaultDir = t.TempDir()
		accessFixture(t, s, state)
		before := storageFiles(t, s.cfg.VaultDir)
		busy := maps.Clone(s.vaultBusy)
		release, err := s.claimVaultOperation("box", 1001, true)
		if state == "absent" {
			if err != nil {
				t.Fatalf("a restore to a free name: %v", err)
			}
			// The account that restores is told so, and another is not.
			if _, err := s.claimVaultOperation("box", 1001, true); err == nil || !strings.Contains(err.Error(), "already in progress") {
				t.Errorf("a second restore by the same account: %v", err)
			}
			if _, err := s.claimVaultOperation("box", 1002, true); err != helperipc.ErrNoVault {
				t.Errorf("a second restore by another account: %v", err)
			}
			release()
			if len(s.vaultBusy) != 0 || len(s.vaultRestorer) != 0 {
				t.Errorf("reservations left: %v %v", s.vaultBusy, s.vaultRestorer)
			}
			continue
		}
		if err != helperipc.ErrNoVault {
			t.Errorf("%s: restore answered %v, want %q", state, err, helperipc.ErrNoVault)
		}
		if !maps.Equal(busy, s.vaultBusy) || !sameFiles(before, storageFiles(t, s.cfg.VaultDir)) {
			t.Errorf("%s: a refused restore changed something", state)
		}
	}
	for state, want := range map[string]string{
		"readable":         "already exists",
		"running":          "stop the VM",
		"busy":             "already in progress",
		"populated cgroup": "cgroup",
	} {
		for _, uid := range []int{1000, 0} {
			s := testServer(t)
			s.cfg.VaultDir = t.TempDir()
			accessFixture(t, s, state)
			if _, err := s.claimVaultOperation("box", uid, true); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s as %d: %v, want %q", state, uid, err, want)
			}
		}
	}
}
