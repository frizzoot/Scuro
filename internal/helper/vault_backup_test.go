package helper

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"scuro/internal/atomicdir"
	"scuro/internal/fit"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
	"scuro/internal/vaultbackup"
	"scuro/internal/vaultformat"
)

func vaultKeys(t *testing.T) ([]byte, string) {
	t.Helper()
	key, recipient, _, err := vaultbackup.GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(key) })
	return key, recipient
}
func vaultRecord(t *testing.T, s *Server, name string) *vaultMeta {
	t.Helper()
	m, err := readVaultMeta(s.vaultDir(name))
	if err != nil {
		t.Fatal(err)
	}
	return m
}
func vaultSource(t *testing.T) *Server {
	t.Helper()
	s := testServer(t)
	s.cfg.VaultDir = filepath.Join(t.TempDir(), "vaults")
	var cleanups []func() error
	v, err := s.prepareVault(vaultPolicy(t, ""), os.Getuid(), 1000, &cleanups)
	if err != nil {
		t.Fatal(err)
	}
	h, err := (vaultformat.Header{Kind: vaultformat.KindSealed, Blob: []byte("sealed-test-key")}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(v.raw, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(h); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := os.WriteFile(filepath.Join(v.tpmState, "tpm2-00.permall"), []byte("TPM-state"), 0600); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestVaultBackupRestoreAndRefusals(t *testing.T) {
	key, pub := vaultKeys(t)
	source := vaultSource(t)
	var b bytes.Buffer
	if err := source.backupVault(&b, "vlt", vaultRecord(t, source, "vlt"), pub); err != nil {
		t.Fatal(err)
	}
	dest := testServer(t)
	dest.cfg.VaultDir = filepath.Join(t.TempDir(), "vaults")
	if err := dest.restoreVault(bytes.NewReader(b.Bytes()), "vlt", 1001, key); err != nil {
		t.Fatal(err)
	}
	m, err := readVaultMeta(dest.vaultDir("vlt"))
	if err != nil {
		t.Fatal(err)
	}
	if m.Owner != 1001 || m.MiB != 16 || !m.Sealed || m.Boot != nil {
		t.Fatalf("restored metadata: %+v", m)
	}
	if n := diskUse(t, filepath.Join(dest.vaultDir("vlt"), "vault.raw")); n < 16<<20 {
		t.Fatalf("the restored disk has only %d bytes reserved", n)
	}
	for _, p := range []string{"vault.raw", "vault.json", "tpm/tpm2-00.permall"} {
		st, err := os.Lstat(filepath.Join(dest.vaultDir("vlt"), p))
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatalf("private restored file %s: %v", p, err)
		}
	}
	if _, err := dest.claimVaultOperation("vlt", 1001, true); err == nil {
		t.Fatal("restore over existing vault accepted")
	}
	// Publication must also refuse an empty directory created after preflight.
	existing := filepath.Join(t.TempDir(), "existing")
	os.Mkdir(existing, 0700)
	stage := filepath.Join(filepath.Dir(existing), "stage")
	os.Mkdir(stage, 0700)
	if err := atomicdir.RenameNoReplace(stage, existing); err == nil {
		t.Fatal("empty destination overwritten")
	}
	if _, err := source.claimVaultOperation("vlt", 1001, false); err == nil {
		t.Fatal("other owner's backup accepted")
	}
	meta, err := readVaultMeta(source.vaultDir("vlt"))
	if err != nil {
		t.Fatal(err)
	}
	meta.Sealed = false
	payload, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source.vaultDir("vlt"), "vault.json"), payload, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := source.claimVaultOperation("vlt", 1000, false); err == nil || !strings.Contains(err.Error(), "encrypted vault") {
		t.Fatal("unencrypted vault accepted for key-only backup")
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"wrong-name", b.Bytes()}, {"vlt", b.Bytes()[:b.Len()/2]},
	} {
		target := testServer(t)
		target.cfg.VaultDir = filepath.Join(t.TempDir(), "vaults")
		if err := target.restoreVault(bytes.NewReader(tc.data), tc.name, 1000, key); err == nil {
			t.Fatal("invalid restore accepted")
		}
		entries, err := os.ReadDir(target.cfg.VaultDir)
		if err != nil || len(entries) != 0 {
			t.Fatal("failed restore left staged or published data")
		}
	}
	if _, err := os.Stat(source.vaultDir("vlt")); err != nil {
		t.Fatal("source changed")
	}
}

func TestVaultOperationReservations(t *testing.T) {
	s := testServer(t)
	s.cfg.VaultDir = t.TempDir()
	release, err := s.claimVaultOperation("vlt", 1000, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.claimVaultOperation("vlt", 1000, true); err == nil {
		t.Fatal("duplicate operation accepted")
	}
	if _, err := s.reserve(vaultPolicy(t, "")); err == nil {
		t.Fatal("start raced with a vault operation")
	}
	// A restore has no record yet, so a user is told nothing about it; root
	// is told why.
	if err := s.removeVault("vlt", 1000, ""); err != errNoVaultToRemove {
		t.Fatalf("remove raced with a vault operation: %v", err)
	}
	if err := s.removeVault("vlt", 0, ""); err == nil || !strings.Contains(err.Error(), "progress") {
		t.Fatalf("root remove raced with a vault operation: %v", err)
	}
	p := vaultPolicy(t, "")
	p.Name = "other"
	r, err := s.reserve(p)
	if err != nil {
		t.Fatalf("unrelated VM blocked: %v", err)
	}
	s.unreserve(r)
	release()
	s.vms["vlt"] = &running{}
	if _, err := s.claimVaultOperation("vlt", 1000, true); err == nil {
		t.Fatal("running VM accepted")
	}
	delete(s.vms, "vlt")
	a, err := s.claimVaultOperation("one", 1000, true)
	if err != nil {
		t.Fatal(err)
	}
	defer a()
	z, err := s.claimVaultOperation("two", 1000, true)
	if err != nil {
		t.Fatal(err)
	}
	defer z()
	if _, err := s.claimVaultOperation("three", 1000, true); err == nil {
		t.Fatal("unbounded operations accepted")
	}
}

func TestVaultRefusesStateWithRemainingCgroupProcesses(t *testing.T) {
	s := testServer(t)
	s.cfg.VaultDir = t.TempDir()
	cg := filepath.Join(s.cgParent, "vm-vlt")
	os.Mkdir(cg, 0700)
	os.WriteFile(filepath.Join(cg, "cgroup.events"), []byte("populated 1\nfrozen 0\n"), 0600)
	if _, err := s.claimVaultOperation("vlt", 1000, true); err == nil {
		t.Fatal("TPM snapshot allowed with remaining cgroup processes")
	}
	os.WriteFile(filepath.Join(cg, "cgroup.events"), []byte("populated 0\nfrozen 0\n"), 0600)
	release, err := s.claimVaultOperation("vlt", 1000, true)
	if err != nil {
		t.Fatal(err)
	}
	release()
}

func TestVaultUnreadableRecordsAreVisibleWithoutLeakingOwners(t *testing.T) {
	s := testServer(t)
	s.cfg.VaultDir = t.TempDir()
	dir := s.vaultDir("private-other-owner")
	os.Mkdir(dir, 0711)
	os.WriteFile(filepath.Join(dir, "vault.json"), []byte("damaged"), 0600)
	root, err := s.vaults(0)
	if err != nil || len(root) != 1 || root[0].Name != "private-other-owner" || root[0].Error == "" {
		t.Fatalf("root diagnostics: %+v %v", root, err)
	}
	user, err := s.vaults(1000)
	if err != nil || len(user) != 1 || user[0].Name != "" || user[0].Error == "" {
		t.Fatalf("private diagnostics: %+v %v", user, err)
	}
	if _, err := s.vaultInfo("private-other-owner", 1000); err == nil {
		t.Fatal("unreadable metadata treated as usable")
	}
}

func TestVaultBackupStreamsAndDisconnectCleanup(t *testing.T) {
	key, pub := vaultKeys(t)
	s := vaultSource(t)
	cli, srv := unixPair(t)
	done := make(chan struct{})
	go func() {
		s.serveVault(srv, helperipc.Request{Op: helperipc.OpVaultBackup, Name: "vlt", Owner: 1000, BackupRecipient: pub})
		srv.Close()
		close(done)
	}()
	var resp helperipc.Response
	if err := proto.ReadMax(cli, helperipc.TypeResponse, &resp, helperipc.MaxFrame); err != nil || resp.Error != "" {
		t.Fatalf("export reply %v %s", err, resp.Error)
	}
	if id := vaultRecord(t, s, "vlt").ID; len(resp.Vaults) != 1 || id == "" || resp.Vaults[0].ID != id || resp.Vaults[0].Name != "vlt" || resp.Vaults[0].Busy {
		t.Fatalf("the reply does not name the vault: %+v", resp.Vaults)
	}
	archive, err := io.ReadAll(cli)
	if err != nil {
		t.Fatal(err)
	}
	<-done
	cli.Close()
	if _, files, err := vaultbackup.Read(bytes.NewReader(archive), io.Discard, key); err != nil {
		t.Fatal(err)
	} else {
		vaultbackup.ClearState(files)
	}
	target := testServer(t)
	target.cfg.VaultDir = filepath.Join(t.TempDir(), "vaults")
	cli, srv = unixPair(t)
	done = make(chan struct{})
	go func() {
		target.serveVault(srv, helperipc.Request{Op: helperipc.OpVaultRestore, Name: "vlt", Owner: 1000, BackupIdentity: append([]byte(nil), key...)})
		srv.Close()
		close(done)
	}()
	resp = helperipc.Response{}
	if err := proto.ReadMax(cli, helperipc.TypeResponse, &resp, helperipc.MaxFrame); err != nil || resp.Error != "" {
		t.Fatalf("restore reply %v %s", err, resp.Error)
	}
	cli.Write(archive[:4096])
	cli.Close()
	<-done
	if _, err := os.Lstat(target.vaultDir("vlt")); !os.IsNotExist(err) {
		t.Fatal("disconnected restore was published")
	}
	target.mu.Lock()
	busy := len(target.vaultBusy)
	target.mu.Unlock()
	if busy != 0 {
		t.Fatal("disconnected transfer retained reservation")
	}
}

func TestVaultBootRecordOnlyForInitialization(t *testing.T) {
	s := vaultSource(t)
	boot := &vaultbackup.Boot{Image: "base", ManifestDigest: "sha256:" + strings.Repeat("a", 64), Cmdline: "scuro.vault=seal"}
	v := &vaultPlan{dir: s.vaultDir("vlt"), raw: filepath.Join(s.vaultDir("vlt"), "vault.raw"), initializing: true}
	if err := recordInitialVaultBoot(v, boot); err == nil {
		t.Fatal("initialized vault accepted a guessed boot")
	}
	m, err := readVaultMeta(v.dir)
	if err != nil || m.Boot != nil {
		t.Fatalf("initialized vault was changed: %v, %v", m, err)
	}

	// Simulate a first boot that never wrote a header.
	f, err := os.OpenFile(v.raw, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(make([]byte, vaultformat.HeaderSize)); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := recordInitialVaultBoot(v, boot); err != nil {
		t.Fatal(err)
	}
	m, err = readVaultMeta(v.dir)
	if err != nil || m.Boot == nil || *m.Boot != *boot {
		t.Fatalf("initial boot was not saved: %v, %v", m, err)
	}
	retry := *boot
	retry.Cmdline += " scuro.e2e=on"
	if err := recordInitialVaultBoot(v, &retry); err != nil {
		t.Fatal(err)
	}
	m, err = readVaultMeta(v.dir)
	if err != nil || m.Boot == nil || *m.Boot != retry {
		t.Fatalf("empty vault could not retry: %v, %v", m, err)
	}
}

func TestVaultRestoreChecksTheSpaceFirst(t *testing.T) {
	key, pub := vaultKeys(t)
	var b bytes.Buffer
	src := vaultSource(t)
	if err := src.backupVault(&b, "vlt", vaultRecord(t, src, "vlt"), pub); err != nil {
		t.Fatal(err)
	}
	dest := testServer(t)
	dest.cfg.VaultDir = filepath.Join(t.TempDir(), "vaults")
	dest.cfg.Fit = func() fit.Host {
		return fit.Host{Space: func(string) (fit.Space, bool) { return fit.Space{Free: 20 << 20, ID: 1}, true }}
	}
	r := bytes.NewReader(b.Bytes())
	err := dest.restoreVault(r, "vlt", 1001, key)
	if err == nil || !strings.Contains(err.Error(), "the vault disk") {
		t.Fatalf("restore on a full disk: %v", err)
	}
	if read := b.Len() - r.Len(); read > 1<<20 {
		t.Errorf("read %d bytes of the backup before the check", read)
	}
	if left, _ := os.ReadDir(dest.cfg.VaultDir); len(left) != 0 {
		t.Errorf("left %v behind", left)
	}
}

func TestSweepVaultStagingRemovesOnlyUnfinishedRestores(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{".restore-123", "project", ".other"} {
		if err := os.MkdirAll(filepath.Join(dir, d, "tpm"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// A file or a link with the staging prefix is not staging: leave it.
	if err := os.WriteFile(filepath.Join(dir, ".restore-file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, ".restore-link")); err != nil {
		t.Fatal(err)
	}
	sweepVaultStaging(dir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	sweepVaultStaging("", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if _, err := os.Lstat(filepath.Join(dir, ".restore-123")); !os.IsNotExist(err) {
		t.Fatalf("unfinished restore kept: %v", err)
	}
	for _, keep := range []string{"project/tpm", ".other", ".restore-file", ".restore-link"} {
		if _, err := os.Lstat(filepath.Join(dir, keep)); err != nil {
			t.Errorf("%s removed: %v", keep, err)
		}
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("link target removed: %v", err)
	}
}

// A backup for another vault ID sends no archive, and leaves the vault free.
func TestVaultBackupRefusesAnotherVault(t *testing.T) {
	_, pub := vaultKeys(t)
	s := vaultSource(t)
	for id, ok := range map[string]bool{"ANOTHERVAULT": false, vaultRecord(t, s, "vlt").ID: true} {
		cli, srv := unixPair(t)
		go func() {
			s.serveVault(srv, helperipc.Request{Op: helperipc.OpVaultBackup, Name: "vlt", Owner: 1000, BackupRecipient: pub, ExpectedVaultID: id})
			srv.Close()
		}()
		var resp helperipc.Response
		if err := proto.ReadMax(cli, helperipc.TypeResponse, &resp, helperipc.MaxFrame); err != nil || (resp.Error == "") != ok || len(resp.Vaults) == 1 != ok {
			t.Fatalf("%s: %v %+v", id, err, resp)
		}
		if !ok && !strings.Contains(resp.Error, "different from the one selected") {
			t.Error(resp.Error)
		}
		rest, err := io.ReadAll(cli)
		if err != nil || (len(rest) > 0) != ok {
			t.Fatalf("%s: %d bytes, %v", id, len(rest), err)
		}
		release, err := s.claimVaultOperation("vlt", 1000, false)
		if err != nil {
			t.Fatal(err)
		}
		release()
	}
}

func diskUse(t *testing.T, path string) int64 {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st.Sys().(*syscall.Stat_t).Blocks * 512
}
