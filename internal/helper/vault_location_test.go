package helper

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"scuro/internal/digest"
	"scuro/internal/fit"
	"scuro/internal/helperipc"
	"scuro/internal/vaultbackup"
)

// The test host may mount TMPDIR or /dev/shm on its own filesystem.
func testVaultMount(t *testing.T, path string) string {
	t.Helper()
	if path == "default" {
		return ""
	}
	space := fit.Current().Space
	for path != "/" {
		parent := filepath.Dir(path)
		a, aok := space(path)
		b, bok := space(parent)
		if !aok || !bok {
			t.Fatalf("cannot inspect mount for %s", path)
		}
		if a.ID != b.ID {
			break
		}
		path = parent
	}
	return path
}

func TestVaultMoveRoundTrip(t *testing.T) {
	s := vaultSource(t)
	src := s.vaultDir("vlt")
	m, err := readVaultMeta(src)
	if err != nil {
		t.Fatal(err)
	}
	m.Boot = &vaultbackup.Boot{Image: "base", ManifestDigest: "sha256:" + strings.Repeat("a", 64), Cmdline: "console=ttyS0"}
	if err := writeVaultMeta(src, m); err != nil {
		t.Fatal(err)
	}
	pool := t.TempDir()
	q := helperipc.VaultPlacement{Name: "vlt", Parent: pool, Mount: testVaultMount(t, pool), DryRun: true}
	if _, err := s.placeVault(q); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(pool, "vlt")); !os.IsNotExist(err) {
		t.Fatal("preview wrote files")
	}
	q.DryRun = false
	if r := s.Do(helperipc.Request{Op: helperipc.OpVaultPlace, Placement: &q}); r.Error == "" {
		t.Fatal("daemon could select a host path")
	}
	for _, parent := range []string{pool, t.TempDir(), "default"} {
		q.Parent = parent
		q.Mount = testVaultMount(t, parent)
		if _, err := s.placeVault(q); err != nil {
			t.Fatal(err)
		}
		if parent == "default" {
			parent = s.cfg.VaultDir
		}
		dir := filepath.Join(parent, "vlt")
		if dir != s.vaultDir("vlt") {
			t.Fatal("wrong destination")
		}
		v, err := s.vaultInfo("vlt", 1000)
		if err != nil || v.ID != m.ID || v.Path != dir || v.Error != "" || v.Boot == nil || *v.Boot != *m.Boot {
			t.Fatalf("%+v %v", v, err)
		}
		refs, why := s.vaultImageReferences("")
		if why != "" || refs[m.Boot.ManifestDigest] != "vlt" {
			t.Fatalf("lost image pin: %v %s", refs, why)
		}
		b, err := os.ReadFile(filepath.Join(dir, "tpm/tpm2-00.permall"))
		if err != nil || string(b) != "TPM-state" {
			t.Fatal("lost TPM state")
		}
		h, err := readVaultHeader(filepath.Join(dir, "vault.raw"))
		if err != nil || string(h.Blob) != "sealed-test-key" {
			t.Fatal("lost vault header")
		}
		_, pub := vaultKeys(t)
		if err := s.backupVault(&bytes.Buffer{}, "vlt", vaultRecord(t, s, "vlt"), pub); err != nil {
			t.Fatal(err)
		}
		p := vaultPolicy(t, "")
		p.Resources.VaultMiB = 32
		need, size, err := s.startNeed(p, 1000)
		if err != nil || size != 16 || need.Disks[0].Dir != filepath.Join(dir, "vault.raw") {
			t.Fatalf("wrong growth filesystem: %v %v", need, err)
		}
	}
}
func TestVaultCreateMissingMountAndRemove(t *testing.T) {
	s := testServer(t)
	s.cfg.VaultDir = filepath.Join(t.TempDir(), "vaults")
	pool := t.TempDir()
	q := helperipc.VaultPlacement{Name: "vlt", Parent: pool, Mount: testVaultMount(t, pool), Create: true, Owner: 1000, MiB: 16}
	if _, err := s.placeVault(q); err != nil {
		t.Fatal(err)
	}
	if _, err := s.placeVault(q); err == nil {
		t.Fatal("replaced vault")
	}
	if err := os.Rename(pool, pool+".off"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(pool, 0755); err != nil {
		t.Fatal(err)
	}
	var cleanup []func() error
	if _, err := s.prepareVault(vaultPolicy(t, ""), os.Getuid(), 1000, &cleanup); err == nil || !strings.Contains(err.Error(), "mount") {
		t.Fatalf("missing mount: %v", err)
	}
	if err := os.Remove(pool); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(pool+".off", pool); err != nil {
		t.Fatal(err)
	}
	dir := s.vaultDir("vlt")
	if _, err := s.prepareVault(vaultPolicy(t, ""), os.Getuid(), 1000, &cleanup); err != nil {
		t.Fatal(err)
	}
	if err := s.removeVault("vlt", 1001, ""); err == nil {
		t.Fatal("wrong owner allowed")
	}
	if err := s.removeVault("vlt", 1000, ""); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dir, filepath.Join(s.cfg.VaultDir, "vlt")} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("left %s", p)
		}
	}
}
func TestVaultMoveRefusals(t *testing.T) {
	s := vaultSource(t)
	src := s.vaultDir("vlt")
	pool := t.TempDir()
	q := helperipc.VaultPlacement{Name: "vlt", Parent: pool, Mount: testVaultMount(t, pool)}
	refuse := func() {
		t.Helper()
		if _, err := s.placeVault(q); err == nil {
			t.Fatal("move succeeded")
		}
		if s.vaultDir("vlt") != src {
			t.Fatal("location changed")
		}
		if _, err := readVaultHeader(filepath.Join(src, "vault.raw")); err != nil {
			t.Fatal(err)
		}
	}
	s.vms["vlt"] = &running{}
	refuse()
	delete(s.vms, "vlt")
	done, err := s.claimVaultOperation("vlt", 0, false)
	if err != nil {
		t.Fatal(err)
	}
	refuse()
	done()
	s.cfg.Fit = func() fit.Host {
		return fit.Host{Space: func(string) (fit.Space, bool) { return fit.Space{Free: 1}, true }}
	}
	refuse()
	s.cfg.Fit = nil
	q.Parent = filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(pool, q.Parent); err != nil {
		t.Fatal(err)
	}
	refuse()
	q.Parent = pool
	if err := os.Mkdir(filepath.Join(pool, "vlt"), 0700); err != nil {
		t.Fatal(err)
	}
	refuse()
	q.Parent = t.TempDir()
	if err := os.Symlink("/dev/null", filepath.Join(src, "tpm", "evil")); err != nil {
		t.Fatal(err)
	}
	refuse()
}

func TestVaultMoveSecondFilesystem(t *testing.T) {
	pool, err := os.MkdirTemp("/dev/shm", "scuro-vault-test-")
	if err != nil {
		t.Skip(err)
	}
	defer os.RemoveAll(pool)
	s := vaultSource(t)
	t.Setenv("TMPDIR", "/dev/shm") // trust the fixture parent of the destination
	sample := fit.Current()
	a, _ := sample.Space(s.cfg.VaultDir)
	b, _ := sample.Space(pool)
	if a.ID == b.ID || b.Free < 80<<20 {
		t.Skip("need a second filesystem with 80 MiB free")
	}
	if _, err := s.placeVault(helperipc.VaultPlacement{Name: "vlt", Parent: pool, Mount: testVaultMount(t, pool)}); err != nil {
		t.Fatal(err)
	}
	if s.vaultDir("vlt") != filepath.Join(pool, "vlt") {
		t.Fatal("incorrect backing store")
	}
	p := vaultPolicy(t, "")
	p.Resources.VaultMiB = int(b.Free>>20) + 256
	need, _, err := s.startNeed(p, 1000)
	if err != nil || len(sample.Check(need)) == 0 {
		t.Fatalf("expected growth shortfall: %v", err)
	}
}

// Model a crash after publishing the verified data but before switching
// the location. A restart must not adopt, replace or remove either copy.
func TestVaultMoveInterruptedBeforeSelection(t *testing.T) {
	s := vaultSource(t)
	pool := t.TempDir()
	src, dest := s.vaultDir("vlt"), filepath.Join(pool, "vlt")
	m, err := readVaultMeta(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := copyStoppedVault(src, dest, m, false); err != nil {
		t.Fatal(err)
	}
	restarted := testServer(t)
	restarted.cfg.VaultDir = s.cfg.VaultDir
	sweepVaultStaging(restarted.cfg.VaultDir, restarted.log)
	if _, err := restarted.placeVault(helperipc.VaultPlacement{Name: "vlt", Parent: pool, Mount: testVaultMount(t, pool)}); err == nil || !strings.Contains(err.Error(), "destination already exists") {
		t.Fatalf("collision: %v", err)
	}
	if got := restarted.vaultDir("vlt"); got != src {
		t.Fatalf("selected %s", got)
	}
	for _, path := range []string{src, dest} {
		got, err := readVaultMeta(path)
		if err != nil || got.ID != m.ID {
			t.Fatalf("lost %s: %v", path, err)
		}
		if _, err := readVaultHeader(filepath.Join(path, "vault.raw")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOfflineVaultIsolatedUntilOwnershipScan(t *testing.T) {
	s := vaultSource(t)
	s.cfg.MaxVMs = 2
	pool := t.TempDir()
	if _, err := s.placeVault(helperipc.VaultPlacement{Name: "vlt", Parent: pool, Mount: testVaultMount(t, pool)}); err != nil {
		t.Fatal(err)
	}
	s.uidGuardDir = filepath.Join(t.TempDir(), "guards")
	if err := s.loadUIDGuards(); err != nil {
		t.Fatal(err)
	}
	p := vaultPolicy(t, "")
	active, err := s.reserve(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.guardUID(active); err != nil {
		t.Fatal(err)
	}
	var cleanups []func() error
	active.vault, err = s.prepareVault(p, os.Getuid(), 1000, &cleanups)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(pool, pool+".off"); err != nil {
		t.Fatal(err)
	}
	defer os.Rename(pool+".off", pool)
	cleanupErr := active.vault.reclaim()
	if cleanupErr == nil {
		t.Fatal("lost drive allowed UID cleanup")
	}
	s.finishReservation(active, cleanupErr, nil)
	restart := func() *Server {
		t.Helper()
		next := newServer(s.cfg, s.log, s.cgParent)
		next.uidGuardDir = s.uidGuardDir
		if err := next.loadUIDGuards(); err != nil {
			t.Fatal(err)
		}
		if err := next.guardUnrecordedOwnership(); err != nil {
			t.Fatal(err)
		}
		return next
	}
	next := restart()
	if _, err := next.reserve(p); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("offline reservation: %v", err)
	}
	if _, _, err := next.startNeed(p, 1000); err == nil {
		t.Fatal("preview allowed offline vault")
	}
	other := vaultPolicy(t, "")
	other.Name = "local"
	r, err := next.reserve(other)
	if err != nil || r.slot == active.slot {
		t.Fatalf("local reservation: %v, %v", r, err)
	}
	if _, err := next.prepareVault(other, os.Getuid(), 1000, &cleanups); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(pool+".off", pool); err != nil {
		t.Fatal(err)
	}
	if _, err := next.resolveVault(p.Name); err == nil {
		t.Fatal("unscanned drive admitted")
	}
	scanned := restart()
	if _, err := scanned.resolveVault(p.Name); err != nil {
		t.Fatal(err)
	}
	if !scanned.slots[active.slot] {
		t.Fatal("lost interrupted UID guard")
	}
}

func TestVaultMountBoundary(t *testing.T) {
	for _, base := range []string{"media", "srv", "mnt", "custom"} {
		root := filepath.Join(t.TempDir(), base, "drive")
		pool := filepath.Join(root, "vaults")
		if err := os.MkdirAll(pool, 0755); err != nil {
			t.Fatal(err)
		}
		for _, mount := range []string{"", root, root + "-other", root + "/.."} {
			if err := checkVaultMountRoot(pool, mount); err == nil {
				t.Fatalf("accepted %s under %q", pool, mount)
			}
		}
		s := vaultSource(t)
		for _, create := range []bool{false, true} {
			name := "vlt"
			size := 0
			if create {
				name = "fresh"
				size = 16
			}
			if _, err := s.placeVault(helperipc.VaultPlacement{Name: name, Parent: pool, Mount: root, Create: create, MiB: size}); err == nil || !strings.Contains(err.Error(), "separate filesystem") {
				t.Fatalf("mount check: %v", err)
			}
			if _, err := os.Lstat(filepath.Join(pool, name)); !os.IsNotExist(err) {
				t.Fatal("wrote to absent mount")
			}
		}
	}
}

func TestVaultMoveCopiesAndReservesFullSize(t *testing.T) {
	s := vaultSource(t)
	raw := filepath.Join(s.vaultDir("vlt"), "vault.raw")
	f, err := os.OpenFile(raw, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("middle"), 8<<20); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := digest.File(raw)
	if err != nil {
		t.Fatal(err)
	}
	// Preallocated vaults need their full size at the destination, even
	// when most of the disk is zeros.
	s.cfg.Fit = func() fit.Host {
		return fit.Host{Space: func(string) (fit.Space, bool) { return fit.Space{Free: 66 << 20}, true }}
	}
	tight := t.TempDir()
	if _, err := s.placeVault(helperipc.VaultPlacement{Name: "vlt", Parent: tight, Mount: testVaultMount(t, tight)}); err == nil {
		t.Fatal("moved a vault to a destination without room for its full size")
	}
	if _, err := os.Lstat(filepath.Join(tight, "vlt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refused move left files: %v", err)
	}
	s.cfg.Fit = func() fit.Host {
		return fit.Host{Space: func(string) (fit.Space, bool) { return fit.Space{Free: 1 << 30}, true }}
	}
	pool := t.TempDir()
	if _, err := s.placeVault(helperipc.VaultPlacement{Name: "vlt", Parent: pool, Mount: testVaultMount(t, pool)}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(pool, "vlt", "vault.raw")
	after, err := digest.File(path)
	if err != nil || after != before {
		t.Fatalf("vault content changed: %v", err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	if st.Size != 16<<20 {
		t.Fatalf("logical size=%d", st.Size)
	}
	probe := filepath.Join(pool, "fallocate-probe")
	pf, err := os.Create(probe)
	if err != nil {
		t.Fatal(err)
	}
	supported := syscall.Fallocate(int(pf.Fd()), 0, 0, 4096) == nil
	pf.Close()
	os.Remove(probe)
	if supported && st.Blocks*512 < 16<<20 {
		t.Fatalf("destination not reserved: allocated=%d", st.Blocks*512)
	}
}
