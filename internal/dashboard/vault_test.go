package dashboard

import (
	"strings"
	"testing"

	"scuro/internal/helperipc"
)

func TestVaultDashboardDetailsAndBackup(t *testing.T) {
	m := storageModel()
	m.stSec = stVaults
	m.stSel[stVaults] = 1
	a := press(m, "\r")
	if a == nil || a.Req.Op != helperipc.OpVaultShow || a.Req.Name != "notes" || m.mode != modeVault {
		t.Fatal("vault details not opened")
	}
	m.result(dashResult{act: *a, resp: &helperipc.Response{Vaults: []helperipc.VaultInfo{m.stor.Vaults[1]}}})
	out := plainScreen(m)
	for _, want := range []string{"Vault: notes", "Unchecked", "Boot", "Unknown"} {
		if !strings.Contains(out, want) {
			t.Errorf("details missing %q", want)
		}
	}
	press(m, "b")
	if m.mode != modeText {
		t.Fatal("backup did not ask for a destination")
	}
	m.text.done("/tmp/new-backup")
	if !strings.Contains(m.text.prompt, "Public recovery key") {
		t.Fatal("backup asked for the wrong key")
	}
	a = m.text.done("/tmp/recipient.pub")
	if a == nil || a.Req.Op != opVaultBackup || len(a.Argv) != 3 || a.Argv[0] != "notes" {
		t.Fatal("backup action does not use selected vault")
	}
	if len(a.Req.BackupIdentity) != 0 {
		t.Fatal("dashboard retained a private backup key")
	}
}

func TestVaultDashboardReadOnlyAndRestoreReview(t *testing.T) {
	m := storageModel()
	m.stSec = stVaults
	m.stSel[stVaults] = 1
	m.readOnly = true
	if a := press(m, "b"); a != nil || m.mode != modeStorage {
		t.Fatal("read-only dashboard allowed backup")
	}
	if a := press(m, "r"); a != nil || m.mode != modeStorage {
		t.Fatal("read-only dashboard allowed restore")
	}
	press(m, "v")
	if m.mode != modeText {
		t.Fatal("read-only dashboard refused verification")
	}
	m.text.done("/tmp/backup")
	a := m.text.done("/tmp/private-identity")
	if a == nil || a.Req.Op != opVaultVerify || len(a.Req.BackupIdentity) != 0 {
		t.Fatal("verification must pass only identity file path to the local worker")
	}
	m = storageModel()
	m.stSec = stVaults
	press(m, "r")
	m.text.done("notes")
	m.text.done("/tmp/backup")
	m.text.done("/tmp/key")
	if m.mode != modeConfirm || !strings.Contains(m.prompt, "refuses if a vault with that name already exists") || m.confirm.Req.Op != opVaultRestore {
		t.Fatal("restore did not review original name and no-overwrite behavior")
	}
}

func TestVaultDashboardHelpFooterAndReadOnlyDispatch(t *testing.T) {
	m := storageModel()
	m.stSec = stVaults
	m.stSel[stVaults] = 1
	hint := m.keyHint(80)
	for _, label := range []string{"Enter Details", "b Back Up", "v Verify Backup", "r Restore"} {
		if !strings.Contains(hint, label) {
			t.Errorf("80-column footer hides %s", label)
		}
	}
	if !readOnlyOps[helperipc.OpVaultShow] || !readOnlyOps[opVaultVerify] || readOnlyOps[opVaultBackup] || readOnlyOps[opVaultRestore] {
		t.Fatal("runtime read-only dispatch does not match vault actions")
	}
	m.openVault()
	press(m, "?")
	if m.mode != modeHelp || m.helpTopic() != "Assets" {
		t.Fatal("vault help lost the current screen")
	}
	seen, verify := false, false
	for _, r := range m.helpRows() {
		if r.group == "Vaults" && r.action == "Back Up" {
			seen = true
		}
		if r.group == "Vaults" && r.action == "Verify Backup" {
			verify = true
		}
	}
	if !seen || !verify {
		t.Fatal("per-screen help omits vault backup or existing-backup verification")
	}
	m.mode = modeNet
	if strings.Contains(m.keyHint(100), "Verify Backup") || strings.Contains(m.keyHint(100), "Back Up") {
		t.Fatal("vault shortcuts leaked into Network after visiting Vaults")
	}
}

func TestVaultUpgradeTwoPresses(t *testing.T) {
	m := storageModel()
	m.stSec = stVaults
	m.stSel[stVaults] = 1
	v := m.stor.Vaults[1]
	if v.Mode != helperipc.VaultSealed {
		t.Skip("fixture vault is not encrypted")
	}
	// First press plans: a daemon request, nothing asked yet.
	a := m.vaultUpgradePrompt()
	if a == nil || a.Req.Op != helperipc.OpVaultUpgrade || a.Req.VaultUpgrade != helperipc.VaultUpgradePlan || a.Req.Name != v.Name {
		t.Fatalf("first press did not plan: %+v", a)
	}
	m.busy = ""
	// Once planned, the next press asks, naming the changes, and then applies.
	m.stor.Vaults[1].Upgrade = helperipc.VaultUpgradePlanned
	m.stor.Vaults[1].UpgradeChanges = []string{"image contents"}
	m.stor.Vaults[1].UpgradeID = "approved-target"
	if a := m.vaultUpgradePrompt(); a != nil || m.mode != modeConfirm || !strings.Contains(m.prompt, "image contents") || m.confirm.Req.VaultUpgrade != helperipc.VaultUpgradeApply {
		t.Fatalf("second press did not ask: mode=%v prompt=%q", m.mode, m.prompt)
	}
	if m.confirm.Req.UpgradeID != "approved-target" {
		t.Fatal("confirmation lost the exact measured target")
	}
	// A moved key waits for the next start.
	m.mode = modeStorage
	m.stor.Vaults[1].Upgrade = helperipc.VaultUpgradeReady
	if a := m.vaultUpgradePrompt(); a != nil || m.mode == modeConfirm {
		t.Fatal("a ready upgrade asked again")
	}
	// Read-only dashboards never send it.
	if readOnlyOps[helperipc.OpVaultUpgrade] {
		t.Fatal("upgrade must not be allowed in read-only mode")
	}
}

// q goes back from a page; only a screen quits.
func TestQGoesBackFromVaultPage(t *testing.T) {
	m := storageModel()
	m.stSec = stVaults
	m.mode = modeStorage
	press(m, "\r")
	if m.mode != modeVault {
		t.Skipf("vault page not opened (mode %v)", m.mode)
	}
	press(m, "q")
	if m.quit || m.mode != modeStorage {
		t.Fatalf("q on the vault page: quit=%v mode=%v", m.quit, m.mode)
	}
	press(m, "q")
	if !m.quit {
		t.Fatal("q on a screen must quit")
	}
}
