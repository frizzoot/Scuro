package helper

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/arch"
	"scuro/internal/imagesig"
	"scuro/internal/vaultbackup"
)

// The images and backups in these tests are for x86-64. A test for ARM says
// so itself.
func TestMain(m *testing.M) {
	arch.SetHost("amd64")
	os.Exit(m.Run())
}

func onARM(t *testing.T) { t.Cleanup(arch.SetHost("arm64")) }

func TestLoadImageOfAnotherArchitecture(t *testing.T) {
	x86, arm := goodManifest, strings.Replace(goodManifest, `"version":2,`, `"version":2,"architecture":"arm64",`, 1)
	load := func(manifest string) error {
		dir := t.TempDir()
		writeImage(t, dir, manifest)
		_, err := LoadImage(dir, "base", false, []imagesig.PublicKey{testKey.pub})
		return err
	}
	refused := func(manifest, want string) {
		t.Helper()
		if err := load(manifest); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v, want %q", err, want)
		}
	}
	if err := load(x86); err != nil {
		t.Error(err)
	}
	refused(arm, "the image base is for an ARM computer, and this host is an x86-64 computer")
	refused(strings.Replace(arm, "arm64", "amd64", 1), "unknown architecture")
	onARM(t)
	if err := load(arm); err != nil {
		t.Error(err)
	}
	refused(x86, "the image base is for an x86-64 computer, and this host is an ARM computer")
}

// A vault is sealed to a kernel of its own architecture. A refused restore
// must leave nothing.
func TestRestoreBackupOfAnotherArchitecture(t *testing.T) {
	key, pub := vaultKeys(t)
	source := vaultSource(t)
	backup := func(boot *vaultbackup.Boot) []byte {
		t.Helper()
		meta, err := readVaultMeta(source.vaultDir("vlt"))
		if err != nil {
			t.Fatal(err)
		}
		meta.Boot = boot
		data, err := json.Marshal(meta)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(source.vaultDir("vlt"), "vault.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err := source.backupVault(&b, "vlt", vaultRecord(t, source, "vlt"), pub); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	from := func(architecture string) []byte {
		return backup(&vaultbackup.Boot{Image: "base", ManifestDigest: "sha256:" + strings.Repeat("a", 64), Cmdline: "quiet", Architecture: architecture})
	}
	for _, c := range []struct {
		name, host string
		data       []byte
		want       string // part of the error, or "" for none
	}{
		{"alpha 1 on x86", "amd64", from(""), ""},
		{"no boot record on x86", "amd64", backup(nil), ""},
		{"ARM on x86", "amd64", from("arm64"), "the backup of the vault vlt is for an ARM computer"},
		{"unknown on x86", "amd64", from("mips"), "unknown architecture"},
		{"ARM on ARM", "arm64", from("arm64"), ""},
		{"alpha 1 on ARM", "arm64", from(""), "the backup of the vault vlt is for an x86-64 computer"},
		{"no boot record on ARM", "arm64", backup(nil), "for an x86-64 computer"},
		{"unknown on ARM", "arm64", from("mips"), "unknown architecture"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Cleanup(arch.SetHost(c.host))
			s := testServer(t)
			s.cfg.VaultDir = filepath.Join(t.TempDir(), "vaults")
			err := s.restoreVault(bytes.NewReader(c.data), "vlt", 1000, key)
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Fatalf("%v, want %q", err, c.want)
			}
			entries, _ := os.ReadDir(s.cfg.VaultDir)
			if left := c.want != "" && len(entries) != 0; left || c.want == "" && len(entries) != 1 {
				t.Errorf("the vault directory has %v", entries)
			}
		})
	}
}
