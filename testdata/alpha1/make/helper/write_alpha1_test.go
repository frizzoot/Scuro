package helper

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
	"scuro/internal/vaultbackup"
	"scuro/internal/vaultformat"
)

func TestWriteAlpha1(t *testing.T) {
	out := os.Getenv("SCURO_ALPHA1")
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(out, "helper")
	s := testServer(t)
	s.cfg.ImagesDir, s.cfg.MinReleaseDir = filepath.Join(dir, "images"), filepath.Join(dir, "min-release")
	s.cfg.VaultDir, s.cfg.DiskDir, s.cfg.VolumesDir = filepath.Join(dir, "vaults"), filepath.Join(dir, "disks"), filepath.Join(dir, "volumes")
	keys := []imagesig.PublicKey{testKey.pub}
	pub := filepath.Join(out, "etc", "image-keys", "publisher.pub")
	check(os.MkdirAll(filepath.Dir(pub), 0o755))
	check(os.WriteFile(pub, imagesig.MarshalPublic(testKey.pub), 0o644))

	// An image that was replaced. A vault still needs the first build, so the
	// helper kept it.
	manifest := func(release string) string {
		return `{"version":3,"release":` + release + `,"tier":"native","kernel":"vmlinuz","kernel_sha256":"` + kernelHash + `","root":"root.raw","agent_sha256":"` + kernelHash + `",
 "inventory_sha256":"` + kernelHash + `","needs":{"vault":true,"scratch":true,"sources":["packages.example.org"],"login":true},
 "verity":{"data_blocks":10,"root_hash":"` + kernelHash + `","salt":"-"}}`
	}
	writeImage(t, s.cfg.ImagesDir, manifest("1"))
	first, err := LoadImage(s.cfg.ImagesDir, "base", false, keys)
	check(err)
	pin, err := pinNativeImage(s.cfg.ImagesDir, "base", "/sys/fs/cgroup/scuro/vm-web", first, false)
	check(err)
	check(pin.Close())
	check(os.RemoveAll(filepath.Join(s.cfg.ImagesDir, "base")))
	writeImage(t, s.cfg.ImagesDir, manifest("2"))
	second, err := LoadImage(s.cfg.ImagesDir, "base", false, keys)
	check(err)
	check(RaiseMinRelease(s.cfg.MinReleaseDir, "base", 2, false))

	// Three vaults: sealed, sealed with an upgrade that is not finished, and plain.
	boot := func(img *Image) vaultbackup.Boot {
		return vaultbackup.Boot{Image: "base", ManifestDigest: img.ManifestDigest, Cmdline: "quiet scuro.kernel_sha256=" + kernelHash + " scuro.volumes=nvidia:/driver"}
	}
	for _, name := range []string{"sealed", "pending", "plain"} {
		p := vaultPolicy(t, map[bool]string{true: `,"vault_seal":"off_insecure"`}[name == "plain"])
		p.Name = name
		var cleanups []func() error
		v, err := s.prepareVault(p, os.Getuid(), 1000, &cleanups)
		check(err)
		h := vaultformat.Header{Kind: vaultformat.KindSealed, Blob: []byte("made-up blob one")}
		if name == "plain" {
			h = vaultformat.Header{Kind: vaultformat.KindPlain}
		} else {
			b := boot(first)
			check(recordInitialVaultBoot(v, &b))
			check(os.WriteFile(filepath.Join(v.tpmState, "tpm2-00.permall"), []byte("made-up TPM state"), 0o600))
		}
		if name == "pending" {
			h.Next = []byte("made-up blob two")
			m, err := readVaultMeta(v.dir)
			check(err)
			m.Pending = &vaultPending{Boot: boot(second), Target: kernelHash, Ready: true}
			m.UpgradeError = "The VM did not start"
			check(writeVaultMeta(v.dir, m))
		}
		b, err := h.Encode()
		check(err)
		f, err := os.OpenFile(v.raw, os.O_WRONLY, 0)
		check(err)
		_, err = f.Write(b)
		check(err)
		check(f.Close())
	}

	// A backup, and the key that opens it.
	key, recipient := vaultKeys(t)
	backup := filepath.Join(out, "backup")
	check(os.MkdirAll(backup, 0o755))
	check(os.WriteFile(filepath.Join(backup, "identity.key"), key, 0o600))
	check(os.WriteFile(filepath.Join(backup, "recipient.pub"), []byte(recipient), 0o644))
	var b bytes.Buffer
	z, err := gzip.NewWriterLevel(&b, gzip.BestCompression)
	check(err)
	check(s.backupVault(z, "sealed", recipient))
	check(z.Close())
	check(os.WriteFile(filepath.Join(backup, "sealed.scuro-vault.gz"), b.Bytes(), 0o644))

	// The disks are mostly empty, so only their first block is kept.
	for _, name := range []string{"sealed", "pending", "plain"} {
		check(os.Truncate(filepath.Join(s.vaultDir(name), "vault.raw"), vaultformat.HeaderSize))
	}

	// An imported disk that boots with UEFI, and a VM with its own copy.
	writeDiskImage(t, s.cfg.ImagesDir, "imported", diskManifest(func(m string) string { return strings.Replace(m, `"bios"`, `"uefi"`, 1) }))
	s.cfg.OVMFCode, s.cfg.OVMFVars = "/made-up/OVMF_CODE.fd", filepath.Join(t.TempDir(), "vars.fd")
	check(os.WriteFile(s.cfg.OVMFVars, []byte("made-up UEFI variables"), 0o600))
	img, err := LoadImage(s.cfg.ImagesDir, "imported", false, keys)
	check(err)
	var cleanups []func() error
	_, err = s.prepareDisk(diskTestPolicy(t, "files", ""), "imported", img, os.Getuid(), 1000, &cleanups)
	check(err)

	check(os.MkdirAll(s.cfg.VolumesDir, 0o755))
	writeVolume(t, s.cfg.VolumesDir, "nvidia", `{"version":1,"verity":{"data_blocks":2,"root_hash":"`+kernelHash+`","salt":"cd"},
 "driver":{"vendor":"nvidia","version":"595.112.07","revision":2,"kernel_sha256":"`+kernelHash+`","devices":["2484"]}}`)

	// A record that a VM's cleanup was cut off.
	s.uidGuardDir = filepath.Join(dir, "uid-guards")
	check(os.MkdirAll(s.uidGuardDir, 0o700))
	r := &running{uid: 64000, info: helperipc.VMInfo{Name: "gpu-box", GPUs: []string{"0000:01:00.0"}}}
	check(s.writeGuard(r, s.uidGuardPath(r), "cgroup_busy"))
}
