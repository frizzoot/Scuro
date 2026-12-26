package helper

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/tpm"
	"scuro/internal/vaultbackup"
	"scuro/internal/vaultformat"
)

const (
	upOldCmd = `console=ttyS0 dm-mod.create="root,,,ro,0 8 verity 1 /dev/vda /dev/vda 4096 4096 1 2 sha256 aaaa 11" scuro.vault=seal scuro.tpm=on`
	upNewCmd = `console=ttyS0 dm-mod.create="root,,,ro,0 8 verity 1 /dev/vda /dev/vda 4096 4096 1 2 sha256 bbbb 22" scuro.vault=seal scuro.tpm=on`
)

func writeHeader(t *testing.T, raw string, h vaultformat.Header) {
	t.Helper()
	b, err := h.Encode()
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(raw, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt(b, 0); err != nil {
		t.Fatal(err)
	}
}

func answer(t *testing.T, dir string, up vaultformat.Upgrade) {
	t.Helper()
	b, err := up.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, upgradeDiskName), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestVaultUpgradeRecord(t *testing.T) {
	s := testServer(t)
	s.cfg.VaultDir = filepath.Join(t.TempDir(), "vaults")
	var cleanups []func() error
	vp, err := s.prepareVault(vaultPolicy(t, ""), os.Getuid(), 1000, &cleanups)
	if err != nil {
		t.Fatal(err)
	}
	digest := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	oldBoot := &vaultbackup.Boot{Image: "base", ManifestDigest: digest("a"), Cmdline: upOldCmd}
	newBoot := &vaultbackup.Boot{Image: "base", ManifestDigest: digest("b"), Cmdline: upNewCmd}
	m, _ := readVaultMeta(vp.dir)
	m.Boot = oldBoot
	if err := writeVaultMeta(vp.dir, m); err != nil {
		t.Fatal(err)
	}

	// The first start of this VM failed, so its vault has a boot and no key.
	if _, err := s.vaultUpgradeMeta("vlt", "base", vaultformat.UpgradeMeasure, 1000); err == nil || !strings.Contains(err.Error(), "needs no upgrade") {
		t.Fatalf("upgrade of a vault without a key: %v", err)
	}
	if v, err := s.vaultInfo("vlt", 1000); err != nil || !v.Empty || v.Boot == nil {
		t.Fatalf("a vault without a key: %+v %v", v, err)
	}
	writeHeader(t, vp.raw, vaultformat.Header{Kind: vaultformat.KindSealed, Blob: []byte("old-blob")})
	if v, err := s.vaultInfo("vlt", 1000); err != nil || v.Empty {
		t.Fatalf("a vault with a key: %+v %v", v, err)
	}
	if _, err := s.vaultUpgradeMeta("vlt", "base", vaultformat.UpgradeMeasure, 1000); err != nil {
		t.Fatal(err)
	}
	for name, try := range map[string]func() error{
		"other image": func() error {
			_, err := s.vaultUpgradeMeta("vlt", "other", vaultformat.UpgradeMeasure, 1000)
			return err
		},
		"other user": func() error {
			_, err := s.vaultUpgradeMeta("vlt", "base", vaultformat.UpgradeMeasure, 1001)
			return err
		},
		"no plan": func() error { _, err := s.vaultUpgradeMeta("vlt", "base", vaultformat.UpgradeReseal, 1000); return err },
		"no vault": func() error {
			_, err := s.vaultUpgradeMeta("none", "base", vaultformat.UpgradeMeasure, 1000)
			return err
		},
	} {
		if try() == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	events := vaultformat.Events(upNewCmd, strings.Repeat("1", 64), strings.Repeat("2", 64))
	var te []tpm.Event
	for _, e := range events {
		te = append(te, tpm.Event{Name: e.Name, Value: e.Value})
	}
	pcr := tpm.Replay(te)
	target := hex.EncodeToString(pcr[:])

	// Measure: a guest that reports another command line is not believed.
	lied := append([]vaultformat.Event(nil), events...)
	lied[0].Value = upOldCmd
	answer(t, vp.dir, vaultformat.Upgrade{Mode: vaultformat.UpgradeMeasure, Events: lied, Done: true})
	s.finishVaultUpgrade(&vaultPlan{dir: vp.dir, raw: vp.raw, upgrade: vaultformat.UpgradeMeasure, newBoot: newBoot})
	if m, _ := readVaultMeta(vp.dir); m.Pending != nil || m.UpgradeError == "" {
		t.Fatalf("lying measure answer: %+v", m)
	}
	answer(t, vp.dir, vaultformat.Upgrade{Mode: vaultformat.UpgradeMeasure, Events: events, Done: true})
	s.finishVaultUpgrade(&vaultPlan{dir: vp.dir, raw: vp.raw, upgrade: vaultformat.UpgradeMeasure, newBoot: newBoot})
	m, _ = readVaultMeta(vp.dir)
	if m.Pending == nil || m.Pending.Ready || m.Pending.Target != target || m.UpgradeError != "" {
		t.Fatalf("measure: %+v %+v", m, m.Pending)
	}
	if _, err := os.Stat(filepath.Join(vp.dir, upgradeDiskName)); !os.IsNotExist(err) {
		t.Error("the upgrade disk was left behind")
	}
	if v, _ := s.vaultInfo("vlt", 1000); v.Upgrade != helperipc.VaultUpgradePlanned || len(v.UpgradeChanges) != 1 || v.UpgradeChanges[0] != "image contents" {
		t.Fatalf("planned info: %+v", v)
	}
	p := vaultPolicy(t, "")
	if got, err := s.vaultBootForStart(p, "base", 1000, false); err != nil || *got != *oldBoot {
		t.Fatalf("an unapproved plan replaced the original boot: %v %v", got, err)
	}

	// Reseal: "done" without the second blob in the header is not believed.
	reseal := vaultPlan{dir: vp.dir, raw: vp.raw, upgrade: vaultformat.UpgradeReseal}
	answer(t, vp.dir, vaultformat.Upgrade{Mode: vaultformat.UpgradeReseal, Target: target, Done: true})
	s.finishVaultUpgrade(&reseal)
	if m, _ := readVaultMeta(vp.dir); m.Pending == nil || m.Pending.Ready || m.UpgradeError == "" {
		t.Fatalf("reseal without the blob: %+v", m)
	}
	writeHeader(t, vp.raw, vaultformat.Header{Kind: vaultformat.KindSealed, Blob: []byte("old-blob"), Next: []byte("new-blob")})
	answer(t, vp.dir, vaultformat.Upgrade{Mode: vaultformat.UpgradeReseal, Target: target, Done: true})
	s.finishVaultUpgrade(&reseal)
	m, _ = readVaultMeta(vp.dir)
	if m.Pending == nil || !m.Pending.Ready || m.UpgradeError != "" || m.Boot.ManifestDigest != digest("a") {
		t.Fatalf("reseal: %+v %+v", m, m.Pending)
	}
	if got, err := s.vaultBootForStart(p, "base", 1000, false); err != nil || *got != *newBoot {
		t.Fatalf("normal start did not pick the approved target: %v %v", got, err)
	}
	if got, err := s.vaultBootForStart(p, "base", 1000, true); err != nil || *got != *oldBoot {
		t.Fatalf("recovery did not pick the original boot: %v %v", got, err)
	}
	if _, err := s.vaultBootForStart(p, "base", 1001, true); err == nil {
		t.Fatal("recovery bypassed vault ownership")
	}

	// Starts: the old boot and the upgrade's target are let through, nothing else.
	plan := func() *vaultPlan { return &vaultPlan{sealed: true, recorded: m.Boot, pending: m.Pending} }
	if v := plan(); checkVaultBoot("vlt", v, upOldCmd, digest("a")) != nil || v.completing {
		t.Fatal("old boot while pending")
	}
	if v := plan(); checkVaultBoot("vlt", v, upNewCmd, digest("b")) != nil || !v.completing {
		t.Fatal("target boot refused")
	}
	if checkVaultBoot("vlt", plan(), upNewCmd, digest("c")) == nil {
		t.Fatal("another build with the target's command line accepted")
	}
	if checkVaultBoot("vlt", plan(), strings.Replace(upNewCmd, "bbbb", "cccc", 1), digest("b")) == nil {
		t.Fatal("a third boot accepted")
	}

	// A target boot that did not open the vault (both blobs still there) changes nothing.
	done := vaultPlan{dir: vp.dir, raw: vp.raw, completing: true}
	s.finishVaultUpgrade(&done)
	s.recordMovedVaults()
	if m, _ := readVaultMeta(vp.dir); m.Pending == nil || m.Boot.ManifestDigest != digest("a") {
		t.Fatalf("record moved before the guest opened the vault: %+v", m)
	}
	// Once the guest made the second blob the only one, the record follows.
	writeHeader(t, vp.raw, vaultformat.Header{Kind: vaultformat.KindSealed, Blob: []byte("new-blob")})
	if _, err := s.vaultBootForStart(p, "base", 1000, true); err == nil {
		t.Fatal("offered the original boot after its key was replaced")
	}
	if got, err := s.vaultBootForStart(p, "base", 1000, false); err != nil || got == nil || *got != *newBoot {
		t.Fatalf("an interrupted host record update lost the approved boot: %v %v", got, err)
	}
	if release, err := s.claimVaultOperation("vlt", 1000, false); err == nil {
		release()
		t.Fatal("backup accepted before the new boot record was committed")
	}
	// A helper that was ended before the VM exited finishes the record when it
	// starts again. Until then the vault takes no other upgrade.
	before := *m
	if _, err := s.vaultUpgradeMeta("vlt", "base", vaultformat.UpgradeMeasure, 1000); err == nil {
		t.Fatal("an upgrade was planned from a boot that no longer opens the vault")
	}
	s.recordMovedVaults()
	if m, _ := readVaultMeta(vp.dir); m.Pending != nil || *m.Boot != *newBoot {
		t.Fatalf("after a restart: %+v", m)
	}
	if _, err := s.vaultUpgradeMeta("vlt", "base", vaultformat.UpgradeMeasure, 1000); err != nil {
		t.Fatalf("the next upgrade after a restart: %v", err)
	}
	if err := writeVaultMeta(vp.dir, &before); err != nil {
		t.Fatal(err)
	}
	s.finishVaultUpgrade(&done)
	m, _ = readVaultMeta(vp.dir)
	if m.Pending != nil || m.Boot.ManifestDigest != digest("b") || m.Boot.Cmdline != upNewCmd {
		t.Fatalf("completed: %+v", m)
	}
	if v, _ := s.vaultInfo("vlt", 1000); v.Upgrade != "" {
		t.Fatalf("info after completion: %+v", v)
	}
	if vault, image := VaultNeedingImage(s.cfg.VaultDir, digest("b")); vault != "vlt" || image != "base" {
		t.Fatalf("needed build: %q %q", vault, image)
	}
	if vault, _ := VaultNeedingImage(s.cfg.VaultDir, digest("a")); vault != "" {
		t.Fatalf("a build no vault is sealed to any more is reported as needed by %q", vault)
	}
}

func TestRecoverVaultBootWritesOnlyACheckedRecord(t *testing.T) {
	s := vaultSource(t)
	v := &vaultPlan{dir: s.vaultDir("vlt"), raw: filepath.Join(s.vaultDir("vlt"), "vault.raw"),
		upgrade: helperipc.VaultRecoverBoot, newBoot: &vaultbackup.Boot{
			Image: "base", ManifestDigest: "sha256:" + strings.Repeat("a", 64), Cmdline: upOldCmd,
		},
		recoveryTarget: strings.Repeat("1", 64)}
	if _, err := s.vaultBootForStart(vaultPolicy(t, ""), "base", 1000, false); err == nil {
		t.Fatal("normal start guessed a missing boot")
	}
	if _, err := s.vaultRecoveryMeta("vlt", 1000); err != nil {
		t.Fatal(err)
	}
	var err error
	v.recoveryDisk, err = recoveryVaultHeader(v.raw, t.TempDir(), os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	// A guest reply alone, without the second key in the disposable header,
	// cannot restore the record.
	reply := vaultformat.Upgrade{Mode: vaultformat.UpgradeReseal, Target: v.recoveryTarget, Done: true}
	answer(t, v.dir, reply)
	s.finishVaultUpgrade(v)
	m, err := readVaultMeta(v.dir)
	if err != nil || m.Boot != nil || m.UpgradeError == "" {
		t.Fatalf("unproven boot was accepted: %+v, %v", m, err)
	}
	writeHeader(t, v.recoveryDisk, vaultformat.Header{Kind: vaultformat.KindSealed, Blob: []byte("sealed-test-key"), Next: []byte("probe-blob")})
	answer(t, v.dir, reply)
	s.finishVaultUpgrade(v)
	got, err := s.vaultBootForStart(vaultPolicy(t, ""), "base", 1000, false)
	if err != nil || got == nil || *got != *v.newBoot {
		t.Fatalf("normal start did not reuse the recovered boot: %+v, %v", got, err)
	}
	if _, err := s.vaultRecoveryMeta("vlt", 1000); err == nil {
		t.Fatal("recovery could replace an existing valid record")
	}
	h, err := readVaultHeader(v.raw)
	if err != nil || string(h.Blob) != "sealed-test-key" || len(h.Next) != 0 {
		t.Fatalf("recovery changed the original vault key: %+v, %v", h, err)
	}
}
