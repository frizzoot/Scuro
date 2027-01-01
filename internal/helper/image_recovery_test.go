package helper

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
	"scuro/internal/imagework"
	"scuro/internal/vaultbackup"
	"scuro/internal/vaultformat"
)

func recoveryPin(t *testing.T, s *Server, name, digest, events string) *imagework.Dir {
	t.Helper()
	group := filepath.Join(s.cfg.CgroupRoot, "vm-"+name)
	if err := os.MkdirAll(group, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(group, "cgroup.events"), []byte(events), 0o644); err != nil {
		t.Fatal(err)
	}
	d, err := imagework.Create(filepath.Join(s.cfg.ImagesDir, ".pins"), imagework.Record{
		Version: 1, Kind: imagework.Pin, Image: "base", Digest: digest, Group: group, Phase: "pinned",
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func recoveryVault(t *testing.T, s *Server, boot *vaultbackup.Boot) {
	t.Helper()
	s.cfg.VaultDir = t.TempDir()
	if err := os.Mkdir(s.vaultDir("valuable"), 0o711); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(vaultMeta{Version: 1, Owner: 1000, MiB: 64, Sealed: true, Boot: boot})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.vaultDir("valuable"), "vault.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestImageRecoveryReferencesAndNoInstalledMutation(t *testing.T) {
	s := testServer(t)
	needed := "sha256:" + strings.Repeat("a", 64)
	other := "sha256:" + strings.Repeat("b", 64)
	recoveryVault(t, s, &vaultbackup.Boot{Image: "base", ManifestDigest: needed})
	active := recoveryPin(t, s, "active", other, "populated 0\n")
	surviving := recoveryPin(t, s, "surviving", other, "populated 1\n")
	surviving.Close()
	vault := recoveryPin(t, s, "vault", needed, "populated 0\n")
	vault.Close()
	abandoned := recoveryPin(t, s, "abandoned", other, "populated 0\n")
	abandoned.Close()
	writeImage(t, s.cfg.ImagesDir, releaseManifest("3"))
	os.MkdirAll(s.cfg.MinReleaseDir, 0o755)
	floor := filepath.Join(s.cfg.MinReleaseDir, "base")
	os.WriteFile(floor, []byte("3\n"), 0o600)
	before, _ := os.ReadFile(filepath.Join(s.cfg.ImagesDir, "base/manifest.json"))
	resp := s.Do(helperipc.Request{Op: helperipc.OpImageRecover, Image: "base"})
	if resp.Error != "" {
		t.Fatal(resp.Error)
	}
	states := map[string]helperipc.ImageRecovery{}
	for _, r := range resp.ImageRecovery {
		states[filepath.Base(r.Path)] = r
	}
	for path, want := range map[string]string{active.Path: "active", surviving.Path: "retained", vault.Path: "retained", abandoned.Path: "removed"} {
		if got := states[filepath.Base(path)].State; got != want {
			t.Fatalf("%s: got %q want %s; %+v", path, got, want, resp)
		}
	}
	if !strings.Contains(states[filepath.Base(vault.Path)].Reason, "vault") || !strings.Contains(states[filepath.Base(surviving.Path)].Reason, "processes") {
		t.Fatal(states)
	}
	after, _ := os.ReadFile(filepath.Join(s.cfg.ImagesDir, "base/manifest.json"))
	if !bytes.Equal(before, after) {
		t.Fatal("installed manifest changed")
	}
	if data, _ := os.ReadFile(floor); string(data) != "3\n" {
		t.Fatal("release floor changed")
	}
	active.Close()
	os.WriteFile(filepath.Join(surviving.Record.Group, "cgroup.events"), []byte("populated 0\n"), 0o644)
	os.RemoveAll(s.cfg.VaultDir)
	resp = s.recoverImages("base")
	if resp.Error != "" || len(resp.ImageRecovery) != 3 {
		t.Fatal(resp)
	}
	for _, r := range resp.ImageRecovery {
		if r.State != "removed" {
			t.Fatal(r)
		}
	}
}

func TestUnknownVaultOrCgroupPreventsPinRecovery(t *testing.T) {
	for _, mode := range []string{"unknown boot", "damaged vault", "unsafe metadata", "vault busy", "unreadable group", "ambiguous group", "outside group"} {
		t.Run(mode, func(t *testing.T) {
			s := testServer(t)
			digest := "sha256:" + strings.Repeat("b", 64)
			d := recoveryPin(t, s, "fixture", digest, "populated 0\n")
			d.Close()
			switch mode {
			case "unknown boot":
				recoveryVault(t, s, nil)
			case "damaged vault":
				recoveryVault(t, s, nil)
				os.WriteFile(filepath.Join(s.vaultDir("valuable"), "vault.json"), []byte("bad"), 0o600)
			case "unsafe metadata":
				recoveryVault(t, s, nil)
				os.Chmod(filepath.Join(s.vaultDir("valuable"), "vault.json"), 0o666)
			case "vault busy":
				s.vaultBusy = map[string]bool{"restoring": true}
			case "unreadable group":
				os.Remove(filepath.Join(d.Record.Group, "cgroup.events"))
			case "ambiguous group":
				os.WriteFile(filepath.Join(d.Record.Group, "cgroup.events"), []byte("populated 0\npopulated 1\n"), 0o644)
			case "outside group":
				s.cfg.CgroupRoot = filepath.Join(t.TempDir(), "different-root")
			}
			resp := s.recoverImages("base")
			if resp.Error != "" || len(resp.ImageRecovery) != 1 || resp.ImageRecovery[0].State != "retained" {
				t.Fatal(resp)
			}
			if _, err := os.Stat(d.Path); err != nil {
				t.Fatal("uncertain pin removed", err)
			}
		})
	}
}

func TestStoppedVaultKeepsCompleteSignedBootBundle(t *testing.T) {
	s := testServer(t)
	writeImage(t, s.cfg.ImagesDir, releaseManifest("1"))
	keys := []imagesig.PublicKey{testKey.pub}
	img, err := LoadImage(s.cfg.ImagesDir, "base", false, keys)
	if err != nil {
		t.Fatal(err)
	}
	recoveryVault(t, s, &vaultbackup.Boot{Image: "base", ManifestDigest: img.ManifestDigest})
	pin, err := pinNativeImage(s.cfg.ImagesDir, "base", filepath.Join(s.cfg.CgroupRoot, "vm-fixture"), img, false)
	if err != nil {
		t.Fatal(err)
	}
	s.releaseImagePin(pin, "")
	// A later publication removes the old installed paths. All four original
	// artifacts must still be available, with their original signing identity.
	oldDir := filepath.Join(s.cfg.ImagesDir, ".old-fixture")
	if err := os.Rename(filepath.Join(s.cfg.ImagesDir, "base"), oldDir); err != nil {
		t.Fatal(err)
	}
	writeImage(t, s.cfg.ImagesDir, releaseManifest("2"))
	os.RemoveAll(oldDir)
	restore := t.TempDir()
	os.Mkdir(filepath.Join(restore, "base"), 0o755)
	for _, name := range []string{"manifest.json", "manifest.sig", "vmlinuz", "root.raw"} {
		if err := os.Link(filepath.Join(pin.Path, name), filepath.Join(restore, "base", name)); err != nil {
			t.Fatal(err)
		}
	}
	old, err := LoadImage(restore, "base", false, keys)
	if err != nil || old.Release != 1 || old.ManifestDigest != pin.Record.Digest {
		t.Fatal("old boot bundle lost", old, err)
	}
	resp := s.recoverImages("base")
	if resp.Error != "" || len(resp.ImageRecovery) != 1 || resp.ImageRecovery[0].State != "retained" {
		t.Fatal(resp)
	}
}

// A vault whose upgrade is ready and was never started needs two builds. Both
// stay when the image is replaced, and the vault can move on from the old one.
func TestUnstartedVaultUpgradeOutlastsANewImage(t *testing.T) {
	s := testServer(t)
	keys := []imagesig.PublicKey{testKey.pub}
	var boots [2]vaultbackup.Boot
	var pins [2]*imagework.Dir
	for i := range boots {
		os.RemoveAll(filepath.Join(s.cfg.ImagesDir, "base"))
		writeImage(t, s.cfg.ImagesDir, releaseManifest(string(rune('1'+i))))
		img, err := LoadImage(s.cfg.ImagesDir, "base", false, keys)
		if err != nil {
			t.Fatal(err)
		}
		boots[i] = vaultbackup.Boot{Image: "base", ManifestDigest: img.ManifestDigest, Cmdline: []string{upOldCmd, upNewCmd}[i]}
		if pins[i], err = pinNativeImage(s.cfg.ImagesDir, "base", filepath.Join(s.cfg.CgroupRoot, "vm-valuable"), img, false); err != nil {
			t.Fatal(err)
		}
	}
	recoveryVault(t, s, &boots[0])
	dir := s.vaultDir("valuable")
	m, err := readVaultMeta(dir)
	if err != nil {
		t.Fatal(err)
	}
	m.Pending = &vaultPending{Boot: boots[1], Target: strings.Repeat("1", 64), Ready: true}
	if err := writeVaultMeta(dir, m); err != nil {
		t.Fatal(err)
	}
	raw := filepath.Join(dir, "vault.raw")
	if err := os.WriteFile(raw, make([]byte, vaultformat.HeaderSize), 0o600); err != nil {
		t.Fatal(err)
	}
	writeHeader(t, raw, vaultformat.Header{Kind: vaultformat.KindSealed, Blob: []byte("old-blob"), Next: []byte("new-blob")})
	for _, pin := range pins {
		s.releaseImagePin(pin, "")
	}

	os.RemoveAll(filepath.Join(s.cfg.ImagesDir, "base"))
	writeImage(t, s.cfg.ImagesDir, releaseManifest("3"))
	if err := RaiseMinRelease(s.cfg.MinReleaseDir, "base", 3, false); err != nil {
		t.Fatal(err)
	}
	if resp := s.recoverImages("base"); resp.Error != "" {
		t.Fatal(resp.Error)
	}
	s.recordMovedVaults()
	pol := vaultPolicy(t, "")
	for i, boot := range boots {
		img, err := s.loadVaultBootImage("base", boot.ManifestDigest, keys)
		if err != nil {
			t.Fatalf("build %d is gone: %v", i+1, err)
		}
		if _, err := s.checkBootRelease(pol, "base", img, true, false); err == nil || !strings.Contains(err.Error(), "scuro vault upgrade") {
			t.Errorf("start of build %d: %v", i+1, err)
		}
		if _, err := s.checkBootRelease(pol, "base", img, true, true); err != nil {
			t.Errorf("moving the key with build %d: %v", i+1, err)
		}
	}
	got, err := s.vaultUpgradeMeta("valuable", "base", vaultformat.UpgradeMeasure, 1000)
	if err != nil || *got.Boot != boots[0] {
		t.Fatalf("the next upgrade: %+v %v", got, err)
	}
}

func TestRecoveryRejectsStrayFields(t *testing.T) {
	s := testServer(t)
	for _, req := range []helperipc.Request{
		{Op: helperipc.OpImageRecover, Name: "base"},
		{Op: helperipc.OpImageRecover, Image: "../base"},
		{Op: helperipc.OpImageRecover, Policy: cpuPolicy},
		{Op: helperipc.OpImageRecover, Owner: 1000},
	} {
		if resp := s.Do(req); resp.Error == "" {
			t.Fatalf("accepted %+v", req)
		}
	}
}

func TestPinKeepsManifestFileNames(t *testing.T) {
	s := testServer(t)
	manifest := strings.ReplaceAll(strings.ReplaceAll(releaseManifest("1"), `"vmlinuz"`, `"kernel.bin"`), `"root.raw"`, `"disk.erofs"`)
	writeImage(t, s.cfg.ImagesDir, manifest)
	for old, newName := range map[string]string{"vmlinuz": "kernel.bin", "root.raw": "disk.erofs"} {
		if err := os.Rename(filepath.Join(s.cfg.ImagesDir, "base", old), filepath.Join(s.cfg.ImagesDir, "base", newName)); err != nil {
			t.Fatal(err)
		}
	}
	img, err := LoadImage(s.cfg.ImagesDir, "base", false, []imagesig.PublicKey{testKey.pub})
	if err != nil {
		t.Fatal(err)
	}
	pin, err := pinNativeImage(s.cfg.ImagesDir, "base", filepath.Join(s.cfg.CgroupRoot, "vm-fixture"), img, false)
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Remove()
	for _, name := range []string{"kernel.bin", "disk.erofs", "manifest.json", "manifest.sig"} {
		if _, err := os.Stat(filepath.Join(pin.Path, name)); err != nil {
			t.Fatal("manifest-referenced artifact missing", name, err)
		}
	}
	if filepath.Base(img.Kernel) != "kernel.bin" || filepath.Base(img.Root) != "disk.erofs" {
		t.Fatal("pinned paths differ from manifest")
	}
}
