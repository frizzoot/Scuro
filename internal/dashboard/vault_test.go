package dashboard

import (
	"errors"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/vaultbackup"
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

func TestVaultUpgradeStatesAndStyledDetails(t *testing.T) {
	m := storageModel()
	m.w, m.h = 120, 24
	m.mode = modeStorage
	m.stSec = stVaults
	m.stor.Vaults = []helperipc.VaultInfo{
		{Name: "planned-vm", MiB: 2048, Mode: helperipc.VaultSealed, Upgrade: helperipc.VaultUpgradePlanned, UpgradeChanges: []string{"kernel", "image"}},
		{Name: "ready-vm", MiB: 4096, Mode: helperipc.VaultSealed, Upgrade: helperipc.VaultUpgradeReady, UpgradeChanges: []string{"kernel"}},
		{Name: "failed-vm", MiB: 1024, Mode: helperipc.VaultSealed, UpgradeError: "measured boot mismatch"},
	}

	m.stSel[stVaults] = 0
	out := plainScreen(m)
	for _, want := range []string{"Upgrade planned", "Ready for next boot", "Upgrade failed", "Upgrade planned (kernel, image). Press u again to apply"} {
		if !strings.Contains(out, want) {
			t.Errorf("Assets › Vaults missing %q:\n%s", want, out)
		}
	}

	m.stSel[stVaults] = 1
	out = plainScreen(m)
	if !strings.Contains(out, "Upgrade ready (kernel). The next start uses the new boot.") || !strings.Contains(out, "If needed, press Enter then B to start the previous boot") {
		t.Errorf("Ready vault detail note missing:\n%s", out)
	}

	// Read-only mode and busy/in-use vaults must not advertise unavailable keys.
	m.readOnly = true
	for i, forbidden := range []string{"Press u", "press Enter then B", "Press u"} {
		m.stSel[stVaults] = i
		if got := plainScreen(m); strings.Contains(got, forbidden) {
			t.Errorf("read-only vault %d advertised %q:\n%s", i, forbidden, got)
		}
	}
	m.readOnly = false
	m.stor.Vaults[0].Busy = true
	m.stSel[stVaults] = 0
	if got := plainScreen(m); strings.Contains(got, "Press u") || !strings.Contains(got, "Wait for the current vault operation to finish") {
		t.Errorf("busy planned vault guidance wrong:\n%s", got)
	}
	m.stor.Vaults[0].Busy = false

	m.stSel[stVaults] = 2
	out = plainScreen(m)
	if !strings.Contains(out, "Upgrade failed: measured boot mismatch. Press u to plan again") {
		t.Errorf("Failed vault detail note missing:\n%s", out)
	}

	// Vault details page wraps long manifest digests and upgrade errors at 60 and 80 cols without truncation.
	digest := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789tail99"
	errTail := "re-measure after stopping the VM and checking kernel-end-marker"
	m.mode = modeVault
	m.vaultName = "ready-vm"
	m.vaultDetail = &helperipc.VaultInfo{
		Name:           "ready-vm",
		MiB:            4096,
		Mode:           helperipc.VaultSealed,
		Upgrade:        helperipc.VaultUpgradeReady,
		UpgradeChanges: []string{"kernel"},
		UpgradeError:   "measured boot policy mismatch detected during plan: " + errTail,
		Boot:           &vaultbackup.Boot{Image: "debian", ManifestDigest: digest, Cmdline: "console=ttyS0"},
	}
	for _, width := range []int{60, 80} {
		m.w, m.h = width, 40
		det := plainScreen(m)
		for _, want := range []string{"Vault: ready-vm", "Protection", "Encrypted", "tail99", "kernel-end-marker"} {
			if !strings.Contains(det, want) {
				t.Errorf("vaultScreen at %d cols truncated %q:\n%s", width, want, det)
			}
		}
	}
}

func TestVaultVerifyResultModal(t *testing.T) {
	m := storageModel()
	m.w, m.h = 120, 30
	m.mode = modeStorage
	m.stSec = stVaults

	verifyAct := app.DashAction{Local: true, Req: helperipc.Request{Op: opVaultVerify}, Argv: []string{"/tmp/bak.tar", "/home/alice/.secret/id.key"}, Done: "Verified the backup"}

	// 1. Verified with Boot metadata.
	m.result(dashResult{
		act:  verifyAct,
		resp: &helperipc.Response{Log: "Vault web, public recovery key fingerprint fp123", Vaults: []helperipc.VaultInfo{{Name: "web"}}},
		vaultVerify: &vaultVerifyInfo{
			Name:        "web",
			MiB:         2048,
			Fingerprint: "fp123",
			Boot:        &vaultbackup.Boot{Image: "debian", ManifestDigest: "sha256:abc", Cmdline: "console=ttyS0"},
		},
	})
	if m.mode != modeMenu || m.menu.title != "Backup verified" {
		t.Fatalf("verify success modal: mode=%v title=%q", m.mode, m.menu.title)
	}
	out := plainScreen(m)
	for _, want := range []string{"Backup verified", "Vault: web", "Size: 2048 MiB", "Recovery key: fp123", "Image: debian", "Manifest: sha256:abc", "Boot Options: console=ttyS0", "Guest unlock is not tested"} {
		if !strings.Contains(out, want) {
			t.Errorf("verify success modal missing %q:\n%s", want, out)
		}
	}
	// Dismissing returns to Assets.
	press(m, "\r")
	if m.mode != modeStorage {
		t.Fatalf("dismissing verify modal: mode=%v, want modeStorage", m.mode)
	}

	// 2. Subsequent wrong-key failure must not leak prior success info.
	m.result(dashResult{
		act:  verifyAct,
		resp: &helperipc.Response{},
		err:  errors.New(vaultKeyMismatchPrefix + " otherfp"),
	})
	if m.mode != modeMenu || m.menu.title != "Verification failed" {
		t.Fatalf("key mismatch modal: mode=%v title=%q", m.mode, m.menu.title)
	}
	out = plainScreen(m)
	if !strings.Contains(out, "Wrong recovery key for this backup.") {
		t.Errorf("key mismatch copy missing:\n%s", out)
	}
	if strings.Contains(out, "Vault: web") || strings.Contains(out, "fp123") {
		t.Errorf("key mismatch modal leaked prior verified vault info:\n%s", out)
	}
	press(m, "\x1b")

	// 3. Verified without Boot metadata (older archive).
	m.result(dashResult{
		act:         verifyAct,
		resp:        &helperipc.Response{Vaults: []helperipc.VaultInfo{{Name: "legacy"}}},
		vaultVerify: &vaultVerifyInfo{Name: "legacy", MiB: 512, Fingerprint: "fp999"},
	})
	out = plainScreen(m)
	if !strings.Contains(out, "Vault: legacy") || strings.Contains(out, "Image:") {
		t.Errorf("verify without Boot unexpected output:\n%s", out)
	}
	press(m, "\x1b")

	// 4. Corruption / read error has distinct copy and no identity path leak.
	m.result(dashResult{
		act:  verifyAct,
		resp: &helperipc.Response{},
		err:  sanitizeVaultErr(errors.New("open /home/alice/.secret/id.key: permission denied"), "/home/alice/.secret/id.key"),
	})
	out = plainScreen(m)
	if !strings.Contains(out, "Could not verify this backup.") || strings.Contains(out, "Wrong recovery key") {
		t.Errorf("corruption/read error modal copy wrong:\n%s", out)
	}
	if strings.Contains(out, "/home/alice/.secret/id.key") {
		t.Errorf("verification modal leaked private identity path:\n%s", out)
	}
	press(m, "\x1b")

	// 5. Navigating away to Machines and opening a filter prompt must not be interrupted
	// when verification completes; full details remain accessible in Activity.
	m.mode = modeList
	press(m, "/")
	if m.mode != modeText {
		t.Fatalf("expected filter prompt modeText, got %v", m.mode)
	}
	m.result(dashResult{
		act:  verifyAct,
		resp: &helperipc.Response{Log: "Vault web, public recovery key fingerprint fp123", Vaults: []helperipc.VaultInfo{{Name: "web"}}},
		vaultVerify: &vaultVerifyInfo{
			Name:        "web",
			MiB:         2048,
			Fingerprint: "fp123",
			Boot:        &vaultbackup.Boot{Image: "debian", ManifestDigest: "sha256:abc", Cmdline: "console=ttyS0"},
		},
	})
	if m.mode != modeText {
		t.Fatalf("verify completion interrupted active filter prompt: mode=%v", m.mode)
	}
	// Open the recorded Activity entry and confirm the structured verification details are shown.
	if len(m.msgs) == 0 {
		t.Fatal("expected Activity entry for background vault verify")
	}
	m.mode = modeMessages
	m.actDetail = m.msgs[len(m.msgs)-1].id
	actOut := plainScreen(m)
	for _, want := range []string{"Vault web", "2048 MiB", "fp123", "debian", "sha256:abc"} {
		if !strings.Contains(actOut, want) {
			t.Errorf("Activity entry missing verification detail %q:\n%s", want, actOut)
		}
	}
}
