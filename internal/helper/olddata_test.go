package helper

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
	"scuro/internal/olddata"
	"scuro/internal/policy"
	"scuro/internal/vaultbackup"
	"scuro/internal/vaultformat"
)

const (
	oldKernel  = "8254c329a92850f6d539dd376f4816ee2764517da5e0235514af433164480d7a"
	oldCmdline = "quiet scuro.kernel_sha256=" + oldKernel + " scuro.volumes=nvidia:/driver"
	oldFirst   = "sha256:0ebbe755a1ab6448b12f79ad917ed9de0c8263acf312dd60679f8483b082d402"
	oldSecond  = "sha256:732bb45f3c9c45c03497eae4eb0e232f4fd364b36caf0f5923a01b1c61a90ecd"
)

// oldServer has the images, vaults and disks of a host that ran an earlier release.
func oldServer(t *testing.T, old olddata.Release) (*Server, []imagesig.PublicKey) {
	t.Helper()
	s, dir := testServer(t), old.Dir(t, "helper")
	s.cfg.ImagesDir, s.cfg.MinReleaseDir = filepath.Join(dir, "images"), filepath.Join(dir, "min-release")
	s.cfg.VaultDir, s.cfg.DiskDir, s.cfg.VolumesDir = filepath.Join(dir, "vaults"), filepath.Join(dir, "disks"), filepath.Join(dir, "volumes")
	s.uidGuardDir = filepath.Join(dir, "uid-guards")
	// Only the first block of each vault is kept. The rest was empty.
	for _, name := range []string{"sealed", "pending", "plain"} {
		if err := os.Truncate(filepath.Join(s.vaultDir(name), "vault.raw"), 16<<20); err != nil {
			t.Fatal(err)
		}
	}
	keys, err := LoadTrustedKeys(old.Dir(t, "etc/image-keys"), false)
	if err != nil {
		t.Fatal(err)
	}
	return s, keys
}

func oldPolicy(t *testing.T, name, seal string) *policy.Policy {
	t.Helper()
	p := vaultPolicy(t, seal)
	p.Name = name
	return p
}

func TestReadOldVaults(t *testing.T) {
	olddata.Each(t, func(t *testing.T, old olddata.Release) {
		s, _ := oldServer(t, old)
		list, err := s.vaults(1000)
		if err != nil || len(list) != 3 {
			t.Fatalf("read %d vaults (%v)", len(list), err)
		}
		first := vaultbackup.Boot{Image: "base", ManifestDigest: oldFirst, Cmdline: oldCmdline}
		second := vaultbackup.Boot{Image: "base", ManifestDigest: oldSecond, Cmdline: oldCmdline}
		for _, v := range list {
			mode, upgrade, problem := helperipc.VaultSealed, "", ""
			boot, next := &first, (*vaultbackup.Boot)(nil)
			switch v.Name {
			case "plain":
				mode, boot = helperipc.VaultPlain, nil
			case "pending":
				upgrade, problem, next = helperipc.VaultUpgradeReady, "The VM did not start", &second
			}
			if v.MiB != 16 || v.OwnerUID != 1000 || v.Mode != mode || v.Error != "" || v.Empty || v.Upgrade != upgrade || v.UpgradeError != problem ||
				!reflect.DeepEqual(v.Boot, boot) || !reflect.DeepEqual(v.UpgradeBoot, next) {
				t.Errorf("%s is %+v", v.Name, v)
			}
		}

		// A start uses the boot that opens the vault, and the way back still works.
		for _, c := range []struct {
			name     string
			previous bool
			want     *vaultbackup.Boot
		}{{"sealed", false, &first}, {"pending", false, &second}, {"pending", true, &first}} {
			if got, err := s.vaultBootForStart(oldPolicy(t, c.name, ""), "base", 1000, c.previous); err != nil || !reflect.DeepEqual(got, c.want) {
				t.Errorf("%s (previous: %v) starts with %+v (%v)", c.name, c.previous, got, err)
			}
		}
		if _, err := s.vaultUpgradeMeta("sealed", "base", vaultformat.UpgradeMeasure, 1000); err != nil {
			t.Errorf("the vault cannot be upgraded: %v", err)
		}
		for name, seal := range map[string]string{"sealed": "", "pending": "", "plain": `,"vault_seal":"off_insecure"`} {
			var cleanups []func() error
			v, err := s.prepareVault(oldPolicy(t, name, seal), os.Getuid(), 1000, &cleanups)
			if err != nil {
				t.Errorf("%s does not start: %v", name, err)
				continue
			}
			h, err := readVaultHeader(v.raw)
			if err != nil || (name != "plain") != (h.Kind == vaultformat.KindSealed && string(h.Blob) == "made-up blob one") ||
				(name == "pending") != (string(h.Next) == "made-up blob two") {
				t.Errorf("the start of %s changed its key: %+v (%v)", name, h, err)
			}
			if name != "plain" {
				if b, err := os.ReadFile(filepath.Join(v.tpmState, "tpm2-00.permall")); err != nil || string(b) != "made-up TPM state" {
					t.Errorf("the TPM state of %s is %q (%v)", name, b, err)
				}
			}
		}
	})
}

func TestReadOldImages(t *testing.T) {
	olddata.Each(t, func(t *testing.T, old olddata.Release) {
		s, keys := oldServer(t, old)
		img, err := LoadImage(s.cfg.ImagesDir, "base", false, keys)
		needs := ImageNeeds{Vault: true, Scratch: true, Sources: []string{"packages.example.org"}, Login: true}
		if err != nil || img.ManifestDigest != oldSecond || img.Release != 2 || img.InventorySHA256 != oldKernel || !reflect.DeepEqual(img.Needs, needs) {
			t.Errorf("the image is %+v (%v)", img, err)
		}
		// The first build was replaced. A vault needs it, and only the copy has it.
		kept, err := s.loadVaultBootImage("base", oldFirst, keys)
		if err != nil || kept.Release != 1 {
			t.Errorf("the kept build is %+v (%v)", kept, err)
		}
		refs, problem := s.vaultImageReferences("")
		if problem != "" || refs[oldFirst] == "" || refs[oldSecond] != "pending" {
			t.Errorf("the vaults need %v (%s)", refs, problem)
		}
		if n, err := ReadMinRelease(s.cfg.MinReleaseDir, "base", false); err != nil || n != 2 {
			t.Errorf("the lowest release is %d (%v)", n, err)
		}
		v, m, err := loadVolume(s.cfg.VolumesDir, "nvidia", "/driver", false, keys)
		if err != nil || v == nil || m.Driver == nil || m.Driver.Version != "595.112.07" {
			t.Errorf("the driver volume is %+v (%v)", m, err)
		}
	})
}

func TestReadOldDisks(t *testing.T) {
	olddata.Each(t, func(t *testing.T, old olddata.Release) {
		s, keys := oldServer(t, old)
		s.cfg.OVMFCode, s.cfg.OVMFVars = "/made-up/OVMF_CODE.fd", "/made-up/OVMF_VARS.fd"
		img, err := LoadImage(s.cfg.ImagesDir, "imported", false, keys)
		if err != nil {
			t.Fatal(err)
		}
		m, err := readDiskMeta(s.diskDir("files"))
		made := map[olddata.Release]struct {
			id string
			at int64
		}{olddata.Alpha1: {"54GUENEJJBTDHJFOXFQPAC6GE7", 1798310132}, olddata.Alpha4: {"DBOHYYVJRYRVR3ENXLPM2QTEUC", 1798775887}}[old]
		want := diskMeta{Version: 1, ID: made.id, Owner: 1000, Image: "imported", Release: 1, BaseSHA: img.Disk.SHA256, Size: 59, UEFI: true, Created: made.at}
		if err != nil || *m != want {
			t.Errorf("the disk is %+v (%v)", m, err)
		}
		// The VM keeps its own copy. A new copy would lose what is on it.
		raw := filepath.Join(s.diskDir("files"), "disk.raw")
		changed := bytes.Repeat([]byte("x"), int(img.Disk.Size))
		if err := os.WriteFile(raw, changed, 0o600); err != nil {
			t.Fatal(err)
		}
		var cleanups []func() error
		if _, err := s.prepareDisk(diskTestPolicy(t, "files", ""), "imported", img, os.Getuid(), 1000, &cleanups); err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(raw); err != nil || !bytes.Equal(b, changed) {
			t.Errorf("the start replaced the disk (%v)", err)
		}
		if b, err := os.ReadFile(filepath.Join(s.diskDir("files"), "vars.fd")); err != nil || string(b) != "made-up UEFI variables" {
			t.Errorf("the UEFI variables are %q (%v)", b, err)
		}
		if _, err := s.prepareDisk(diskTestPolicy(t, "files", ""), "imported", img, os.Getuid(), 1001, &cleanups); err == nil {
			t.Error("another user can start the disk")
		}
	})
}

// After a cleanup that was cut off, the user ID and the GPU stay reserved.
func TestReadOldUIDGuard(t *testing.T) {
	olddata.Each(t, func(t *testing.T, old olddata.Release) {
		s, _ := oldServer(t, old)
		if err := s.loadUIDGuards(); err != nil {
			t.Fatal(err)
		}
		if !s.slots[0] || s.gpus["0000:01:00.0"] != "gpu-box" || s.holds["0000:01:00.0"] != "cgroup_busy" {
			t.Errorf("reserved: %v, %v, %v", s.slots, s.gpus, s.holds)
		}
	})
}

func TestRestoreOldBackup(t *testing.T) {
	olddata.Each(t, func(t *testing.T, old olddata.Release) {
		s := testServer(t)
		s.cfg.VaultDir = filepath.Join(t.TempDir(), "vaults")
		z, err := gzip.NewReader(bytes.NewReader(old.File(t, "backup/sealed.scuro-vault.gz")))
		if err != nil {
			t.Fatal(err)
		}
		if err := s.restoreVault(z, "sealed", 1000, old.File(t, "backup/identity.key")); err != nil {
			t.Fatal(err)
		}
		m, err := readVaultMeta(s.vaultDir("sealed"))
		if err != nil || !m.Sealed || m.Owner != 1000 || m.MiB != 16 || m.Boot == nil ||
			*m.Boot != (vaultbackup.Boot{Image: "base", ManifestDigest: oldFirst, Cmdline: oldCmdline}) {
			t.Errorf("the vault is %+v (%v)", m, err)
		}
		h, err := readVaultHeader(filepath.Join(s.vaultDir("sealed"), "vault.raw"))
		if err != nil || string(h.Blob) != "made-up blob one" {
			t.Errorf("the key is %+v (%v)", h, err)
		}
		if b, err := os.ReadFile(filepath.Join(s.vaultDir("sealed"), "tpm", "tpm2-00.permall")); err != nil || !strings.HasPrefix(string(b), "made-up") {
			t.Errorf("the TPM state is %q (%v)", b, err)
		}
	})
}

// The image and the vault of a host with 64-bit ARM name their architecture.
func TestReadOldARMHost(t *testing.T) {
	s, dir := testServer(t), olddata.Alpha4.Dir(t, "arm64/helper")
	s.cfg.ImagesDir, s.cfg.VaultDir = filepath.Join(dir, "images"), filepath.Join(dir, "vaults")
	if err := os.Truncate(filepath.Join(s.vaultDir("sealed"), "vault.raw"), 16<<20); err != nil {
		t.Fatal(err)
	}
	keys, err := LoadTrustedKeys(olddata.Alpha4.Dir(t, "arm64/etc/image-keys"), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadImage(s.cfg.ImagesDir, "base", false, keys); err == nil || !strings.Contains(err.Error(), "for an ARM computer") {
		t.Errorf("on x86-64, the image gives %v", err)
	}
	onARM(t)
	img, err := LoadImage(s.cfg.ImagesDir, "base", false, keys)
	if err != nil {
		t.Fatal(err)
	}
	want := vaultbackup.Boot{Image: "base", ManifestDigest: img.ManifestDigest, Cmdline: "quiet", Architecture: "arm64"}
	if got, err := s.vaultBootForStart(oldPolicy(t, "sealed", ""), "base", 1000, false); err != nil || got == nil || *got != want {
		t.Errorf("the vault starts with %+v (%v)", got, err)
	}
}
