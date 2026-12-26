package helper

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/vaultbackup"
	"scuro/internal/vaultformat"
)

func vaultPolicy(t *testing.T, extra string) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte(`{"version":1,"name":"vlt","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":64,"vault_mib":16` + extra + `},"gpu":{"mode":"none"},"network":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestVaultLifecycle(t *testing.T) {
	s := testServer(t)
	s.cfg.VaultDir = filepath.Join(t.TempDir(), "vaults")
	uid := os.Getuid()
	var cleanups []func() error

	vp, err := s.prepareVault(vaultPolicy(t, ""), uid, 1000, &cleanups)
	if err != nil {
		t.Fatal(err)
	}
	if !vp.sealed {
		t.Error("default vault must be sealed")
	}
	if st, err := os.Stat(vp.raw); err != nil || st.Size() != 16<<20 {
		t.Fatalf("disk: %v %v", st, err)
	}
	if st, err := os.Stat(vp.tpmState); err != nil || !st.IsDir() {
		t.Fatalf("tpm state: %v", err)
	}
	if st, _ := os.Stat(vp.dir); st.Mode().Perm() != 0o711 {
		t.Errorf("vault dir mode %v", st.Mode().Perm())
	}

	// Reopening the same vault works for its owner and root.
	for _, owner := range []int{1000, 0} {
		if _, err := s.prepareVault(vaultPolicy(t, ""), uid, owner, &cleanups); err != nil {
			t.Errorf("owner %d: %v", owner, err)
		}
	}
	// Not for another user, and not with changed size or protection.
	if _, err := s.prepareVault(vaultPolicy(t, ""), uid, 1001, &cleanups); err == nil || !strings.Contains(err.Error(), "belongs to another user") {
		t.Errorf("other user: %v", err)
	}
	if _, err := s.prepareVault(vaultPolicy(t, `,"vault_seal":"off_insecure"`), uid, 1000, &cleanups); err == nil || !strings.Contains(err.Error(), "Refusing to change") {
		t.Errorf("protection change: %v", err)
	}
	// A swapped disk file is refused.
	os.Truncate(vp.raw, 1<<20)
	if _, err := s.prepareVault(vaultPolicy(t, ""), uid, 1000, &cleanups); err == nil {
		t.Error("changed disk accepted")
	}
	os.Truncate(vp.raw, 16<<20)

	// A start told to attach the kept vault finds it, for its owner and
	// root, and refuses one that is not there rather than make it.
	for owner, want := range map[int]string{1000: "", 0: "", 1001: "belongs to another user"} {
		if err := s.checkReattach(vaultPolicy(t, ""), owner, helperipc.ReattachVault); (err == nil) != (want == "") || (err != nil && !strings.Contains(err.Error(), want)) {
			t.Errorf("reattach for %d: %v", owner, err)
		}
	}
	other, _ := policy.Parse([]byte(`{"version":1,"name":"gone","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":64,"vault_mib":16},"gpu":{"mode":"none"},"network":{}}`))
	if err := s.checkReattach(other, 1000, helperipc.ReattachVault); err == nil || !strings.Contains(err.Error(), "no kept vault") {
		t.Errorf("reattach of a missing vault: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.cfg.VaultDir, "gone")); !os.IsNotExist(err) {
		t.Errorf("a refused reattach made a vault: %v", err)
	}
	if err := s.checkReattach(vaultPolicy(t, ""), 1000, "everything"); err == nil {
		t.Error("an unknown kind of kept storage accepted")
	}

	// Listing is per user; root sees all.
	if v, _ := s.vaults(1000); len(v) != 1 || v[0].Name != "vlt" || v[0].Mode != helperipc.VaultSealed || v[0].MiB != 16 {
		t.Errorf("owner list: %+v", v)
	}
	if v, _ := s.vaults(1001); len(v) != 0 {
		t.Errorf("other user sees %+v", v)
	}
	if v, _ := s.vaults(0); len(v) != 1 {
		t.Errorf("root list: %+v", v)
	}
	// The list carries the recorded boot, so a build can name affected vaults.
	if m, err := readVaultMeta(vp.dir); err != nil {
		t.Fatal(err)
	} else {
		m.Boot = &vaultbackup.Boot{Image: "base", ManifestDigest: "sha256:" + strings.Repeat("a", 64), Cmdline: "console=ttyS0"}
		b, _ := json.Marshal(m)
		if err := os.WriteFile(filepath.Join(vp.dir, "vault.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
		if v, _ := s.vaults(1000); len(v) != 1 || v[0].Boot == nil || v[0].Boot.Image != "base" {
			t.Errorf("list without recorded boot: %+v", v)
		}
		m.Boot = nil
		b, _ = json.Marshal(m)
		os.WriteFile(filepath.Join(vp.dir, "vault.json"), b, 0o600)
	}

	// Removal: owner or root only, never while running, and it takes the key.
	if err := s.removeVault("vlt", 1001, ""); err == nil {
		t.Error("other user removed the vault")
	}
	s.vms["vlt"] = &running{}
	if err := s.removeVault("vlt", 1000, ""); err == nil || !strings.Contains(err.Error(), "running") {
		t.Errorf("remove while running: %v", err)
	}
	delete(s.vms, "vlt")
	if err := s.removeVault("../etc", 0, ""); err == nil {
		t.Error("path in vault name accepted")
	}
	if vp.id == "" {
		t.Fatal("new vault did not receive an identity")
	}
	if err := s.removeVault("vlt", 1000, "AnotherVault"); err == nil {
		t.Fatal("a different vault identity permitted removal")
	}
	if err := s.removeVault("vlt", 1000, vp.id); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(vp.dir); !os.IsNotExist(err) {
		t.Error("vault still there")
	}
	if err := s.removeVault("vlt", 0, ""); err == nil {
		t.Error("removing a missing vault must say so")
	}
}

func TestCheckVaultTPM(t *testing.T) {
	sealed, plain := vaultPolicy(t, ""), vaultPolicy(t, `,"vault_seal":"off_insecure"`)
	none, _ := policy.Parse([]byte(cpuPolicy))
	off := tpmPlan{}
	if err := checkVaultTPM(sealed, off); err == nil || !strings.Contains(err.Error(), "-insecure-no-vtpm") {
		t.Errorf("sealed vault without TPM accepted: %v", err)
	}
	if err := checkVaultTPM(sealed, tpmPlan{why: "swtpm is not installed (package swtpm)"}); err == nil || !strings.Contains(err.Error(), "swtpm is not installed") {
		t.Errorf("reason lost: %v", err)
	}
	for name, c := range map[string]struct {
		p  *policy.Policy
		tp tpmPlan
	}{"sealed with TPM": {sealed, tpmPlan{on: true}}, "plain without TPM": {plain, off}, "no vault": {none, off}} {
		if err := checkVaultTPM(c.p, c.tp); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestVaultRequestFields(t *testing.T) {
	s := testServer(t)
	if resp := s.Do(helperipc.Request{Op: helperipc.OpStop, Name: "x", Owner: 5}); resp.Error == "" {
		t.Error("owner accepted on stop")
	}
	if resp := s.Do(helperipc.Request{Op: helperipc.OpVaults, Name: "x"}); resp.Error == "" {
		t.Error("name accepted on vault list")
	}
}

func TestCheckVaultBoot(t *testing.T) {
	const sealedTo = `console=ttyS0 dm-mod.create="root,,,ro,0 8 verity 1 /dev/vda /dev/vda 4096 4096 1 2 sha256 aaaa 11" scuro.vault=seal scuro.tpm=on scuro.kernel_sha256=kk`
	v := &vaultPlan{sealed: true, recorded: &vaultbackup.Boot{Image: "base", Cmdline: sealedTo}}
	if err := checkVaultBoot("web", v, sealedTo+" scuro.trust=newkey", ""); err != nil {
		t.Fatalf("same boot refused: %v", err)
	}
	err := checkVaultBoot("web", v, strings.Replace(sealedTo, "aaaa", "bbbb", 1), "")
	if err == nil || !strings.Contains(err.Error(), "image contents") || !strings.Contains(err.Error(), "scuro vault backup") {
		t.Fatalf("changed image: %v", err)
	}
	for _, skip := range []*vaultPlan{nil, {sealed: false, recorded: v.recorded}, {sealed: true}} {
		if err := checkVaultBoot("web", skip, "other", ""); err != nil {
			t.Fatalf("unchecked case refused: %v", err)
		}
	}
}

func TestVaultGrowth(t *testing.T) {
	s := testServer(t)
	s.cfg.VaultDir = filepath.Join(t.TempDir(), "vaults")
	uid := os.Getuid()
	var cleanups []func() error
	vp, err := s.prepareVault(vaultPolicy(t, ""), uid, 1000, &cleanups)
	if err != nil {
		t.Fatal(err)
	}
	big, _ := policy.Parse([]byte(`{"version":1,"name":"vlt","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":64,"vault_mib":32},"gpu":{"mode":"none"},"network":{}}`))
	// Another user cannot grow it.
	if _, err := s.prepareVault(big, uid, 1001, &cleanups); err == nil || !strings.Contains(err.Error(), "belongs to another user") {
		t.Fatalf("other user grew it: %v", err)
	}
	if st, _ := os.Stat(vp.raw); st.Size() != 16<<20 {
		t.Fatalf("refused growth changed the disk: %d", st.Size())
	}
	plan, err := s.prepareVault(big, uid, 1000, &cleanups)
	if err != nil {
		t.Fatalf("grow: %v", err)
	}
	if st, _ := os.Stat(vp.raw); st.Size() != 16<<20 {
		t.Fatal("planning growth changed the vault before boot admission")
	}
	if err := s.applyVaultGrowth("vlt", plan, &cleanups); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(vp.raw); err != nil || st.Size() != 32<<20 {
		t.Fatalf("disk after growth: %v %v", st, err)
	}
	meta, err := readVaultMeta(vp.dir)
	if err != nil || meta.MiB != 32 {
		t.Fatalf("record after growth: %+v %v", meta, err)
	}
	// It stays grown, and cannot shrink back.
	if _, err := s.prepareVault(big, uid, 1000, &cleanups); err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if _, err := s.prepareVault(vaultPolicy(t, ""), uid, 1000, &cleanups); err == nil || !strings.Contains(err.Error(), "not shrink") {
		t.Fatalf("shrink: %v", err)
	}
}

func TestRefusedVaultSettingsAndBootLeaveSizeAndRecordUnchanged(t *testing.T) {
	s := testServer(t)
	s.cfg.VaultDir = filepath.Join(t.TempDir(), "vaults")
	var cleanups []func() error
	v, err := s.prepareVault(vaultPolicy(t, ""), os.Getuid(), 1000, &cleanups)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := readVaultMeta(v.dir)
	if err != nil {
		t.Fatal(err)
	}
	const cmdline = `scuro.vault=seal scuro.kernel_sha256=original`
	writeHeader(t, v.raw, vaultformat.Header{Kind: vaultformat.KindSealed, Blob: []byte("sealed-key")})
	meta.Boot = &vaultbackup.Boot{Image: "base", Cmdline: cmdline}
	if err := writeVaultMeta(v.dir, meta); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(v.dir, "vault.json"))
	big := vaultPolicy(t, "")
	// The policy itself remains a valid request; only its persisted vault
	// protection/boot state makes admission fail.
	big.Resources.VaultMiB = 32
	big.Resources.VaultSeal = policy.VaultSealOff
	if _, err := s.prepareVault(big, os.Getuid(), 1000, &cleanups); err == nil {
		t.Fatal("changed protection accepted")
	}
	big.Resources.VaultSeal = ""
	plan, err := s.prepareVault(big, os.Getuid(), 1000, &cleanups)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkVaultBoot("vlt", plan, strings.ReplaceAll(cmdline, "original", "replacement"), ""); err == nil {
		t.Fatal("changed boot accepted")
	}
	after, _ := os.ReadFile(filepath.Join(v.dir, "vault.json"))
	st, err := os.Stat(v.raw)
	if err != nil || st.Size() != 16<<20 || !bytes.Equal(before, after) {
		t.Fatalf("refused start mutated vault: stat=%v err=%v", st, err)
	}
	if _, err := s.prepareVault(vaultPolicy(t, ""), os.Getuid(), 1000, &cleanups); err != nil {
		t.Fatalf("original policy no longer works: %v", err)
	}

	// Even after growth has been committed for launch, failure before QEMU
	// starts restores the exact record and original file size.
	if err := checkVaultBoot("vlt", plan, cmdline, ""); err != nil {
		t.Fatal(err)
	}
	start := len(cleanups)
	if err := s.applyVaultGrowth("vlt", plan, &cleanups); err != nil {
		t.Fatal(err)
	}
	for i := len(cleanups) - 1; i >= start; i-- {
		cleanups[i]()
	}
	after, _ = os.ReadFile(filepath.Join(v.dir, "vault.json"))
	st, err = os.Stat(v.raw)
	if err != nil || st.Size() != 16<<20 || !bytes.Equal(before, after) {
		t.Fatal("failed launch did not restore original vault size and record")
	}
}
