package helper

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/imagepublish"
	"scuro/internal/imagesig"
	"scuro/internal/vaultbackup"
)

// restoredVault is a host with an encrypted vault that was never started
// here: its record names the installed build, and no VM has kept that build.
func restoredVault(t *testing.T) (*Server, *Image) {
	t.Helper()
	s := vaultSource(t)
	keys := t.TempDir()
	os.Chmod(keys, 0o755)
	os.WriteFile(filepath.Join(keys, "test.pub"), imagesig.MarshalPublic(testKey.pub), 0o644)
	s.cfg.ImageKeysDir = keys
	s.cfg.CgroupRoot = "/sys/fs/cgroup" // KeptGroup is under it and never exists
	writeImage(t, s.cfg.ImagesDir, releaseManifest("1"))
	img, err := LoadImage(s.cfg.ImagesDir, "base", false, []imagesig.PublicKey{testKey.pub})
	if err != nil {
		t.Fatal(err)
	}
	setVaultBuild(t, s, img.ManifestDigest)
	return s, img
}

func setVaultBuild(t *testing.T, s *Server, digest string) {
	t.Helper()
	m, err := readVaultMeta(s.vaultDir("vlt"))
	if err != nil {
		t.Fatal(err)
	}
	m.Sealed = true
	m.Boot = &vaultbackup.Boot{Image: "base", ManifestDigest: digest, Cmdline: "a"}
	if err := writeVaultMeta(s.vaultDir("vlt"), m); err != nil {
		t.Fatal(err)
	}
}

// replaceImage publishes the build with manifest as scuro-helper
// publish-image -defer-min-release does.
func replaceImage(t *testing.T, s *Server, manifest string) error {
	t.Helper()
	source := t.TempDir()
	writeImage(t, source, manifest)
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, name := range []string{"manifest.json", "manifest.sig", "vmlinuz", "root.raw"} {
		data, err := os.ReadFile(filepath.Join(source, "base", name))
		if err != nil {
			t.Fatal(err)
		}
		tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Size: int64(len(data))})
		tw.Write(data)
	}
	tw.Close()
	_, err := imagepublish.Publisher{
		ImagesDir: s.cfg.ImagesDir, Name: "base", DeferMinimum: true,
		KeepReplaced: func() error {
			_, err := KeepForVault(s.cfg.ImagesDir, s.cfg.VaultDir, "base", false)
			return err
		},
		Validate: func(parent, name string) (uint64, error) {
			img, err := LoadImage(parent, name, false, []imagesig.PublicKey{testKey.pub})
			if err != nil {
				return 0, err
			}
			return img.Release, nil
		},
		Minimum:      func() (uint64, error) { return 1, nil },
		RaiseMinimum: func(uint64) error { return nil },
	}.Publish(&b)
	return err
}

func removeInstalled(s *Server) error {
	_, err := s.removeImage("base", "")
	return err
}

func signAgain(s *Server) error {
	m := []byte(releaseManifest("2"))
	return s.signImage("base", m, imagesig.Sign(testKey.priv, "base", m))
}

func keptBuilds(t *testing.T, s *Server) int {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(s.cfg.ImagesDir, ".pins"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return len(ents)
}

// The build that opens a vault stays, whichever way the installed image goes,
// also when no VM has started with that vault on this host.
func TestBuildOfRestoredVaultIsKept(t *testing.T) {
	keys := []imagesig.PublicKey{testKey.pub}
	for way, change := range map[string]func(*Server) error{
		"replace": func(s *Server) error { return replaceImage(t, s, releaseManifest("2")) },
		"sign":    signAgain,
		"remove":  removeInstalled,
	} {
		t.Run(way, func(t *testing.T) {
			s, img := restoredVault(t)
			if err := change(s); err != nil {
				t.Fatal(err)
			}
			if d, err := manifestDigest(filepath.Join(s.cfg.ImagesDir, "base"), false); err == nil && d == img.ManifestDigest {
				t.Fatal("the installed image did not change")
			}
			if _, err := s.loadVaultBootImage("base", img.ManifestDigest, keys); err != nil {
				t.Fatalf("the vault has lost its build: %v", err)
			}
			if n := keptBuilds(t, s); n != 1 {
				t.Fatalf("%d kept builds", n)
			}
			// It stays while the vault needs it, and goes after that.
			if r := s.recoverImages(""); r.Error != "" || keptBuilds(t, s) != 1 {
				t.Fatalf("cleanup removed a build that a vault needs: %+v", r)
			}
			setVaultBuild(t, s, "sha256:"+strings.Repeat("0", 64))
			if r := s.recoverImages(""); r.Error != "" || keptBuilds(t, s) != 0 {
				t.Fatalf("cleanup left a build that no vault needs: %+v", r)
			}
		})
	}
}

func TestKeepForVault(t *testing.T) {
	keep := func(s *Server) (bool, error) { return KeepForVault(s.cfg.ImagesDir, s.cfg.VaultDir, "base", false) }

	t.Run("one copy", func(t *testing.T) {
		s, _ := restoredVault(t)
		for range 3 {
			if kept, err := keep(s); err != nil || !kept || keptBuilds(t, s) != 1 {
				t.Fatalf("kept %v, %d builds: %v", kept, keptBuilds(t, s), err)
			}
		}
	})
	t.Run("not needed", func(t *testing.T) {
		s, _ := restoredVault(t)
		setVaultBuild(t, s, "sha256:"+strings.Repeat("0", 64))
		if kept, err := keep(s); err != nil || kept || keptBuilds(t, s) != 0 {
			t.Fatalf("kept %v: %v", kept, err)
		}
	})
	t.Run("approved upgrade", func(t *testing.T) {
		s, img := restoredVault(t)
		setVaultBuild(t, s, "sha256:"+strings.Repeat("0", 64))
		m, err := readVaultMeta(s.vaultDir("vlt"))
		if err != nil {
			t.Fatal(err)
		}
		m.Pending = &vaultPending{Boot: vaultbackup.Boot{Image: "base", ManifestDigest: img.ManifestDigest, Cmdline: "b"}}
		if err := writeVaultMeta(s.vaultDir("vlt"), m); err != nil {
			t.Fatal(err)
		}
		if kept, err := keep(s); err != nil || !kept {
			t.Fatalf("kept %v: %v", kept, err)
		}
	})
	t.Run("unreadable vault", func(t *testing.T) {
		s, _ := restoredVault(t)
		if err := os.WriteFile(filepath.Join(s.vaultDir("vlt"), "vault.json"), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		if kept, err := keep(s); err != nil || !kept {
			t.Fatalf("kept %v: %v", kept, err)
		}
	})
	t.Run("another kept build is damaged", func(t *testing.T) {
		s, _ := restoredVault(t)
		if _, err := keep(s); err != nil {
			t.Fatal(err)
		}
		pins, _ := filepath.Glob(filepath.Join(s.cfg.ImagesDir, ".pins", "*"))
		if err := os.Remove(filepath.Join(pins[0], "vmlinuz")); err != nil {
			t.Fatal(err)
		}
		if kept, err := keep(s); err != nil || !kept || keptBuilds(t, s) != 2 {
			t.Fatalf("kept %v, %d builds: %v", kept, keptBuilds(t, s), err)
		}
	})
	t.Run("no vaults and no image", func(t *testing.T) {
		s := testServer(t)
		s.cfg.VaultDir = filepath.Join(t.TempDir(), "none")
		if kept, err := keep(s); err != nil || kept {
			t.Fatalf("kept %v: %v", kept, err)
		}
	})
}

// A build that cannot be kept is not replaced, signed again or removed.
func TestBuildThatCannotBeKeptStays(t *testing.T) {
	for way, change := range map[string]func(*Server) error{
		"replace": func(s *Server) error { return replaceImage(t, s, releaseManifest("2")) },
		"sign":    signAgain,
		"remove":  removeInstalled,
	} {
		t.Run(way, func(t *testing.T) {
			s, img := restoredVault(t)
			if err := os.WriteFile(filepath.Join(s.cfg.ImagesDir, ".pins"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := change(s); err == nil {
				t.Fatal("accepted")
			}
			if d, err := manifestDigest(filepath.Join(s.cfg.ImagesDir, "base"), false); err != nil || d != img.ManifestDigest {
				t.Fatalf("the installed image changed: %s, %v", d, err)
			}
		})
	}
}

// A damaged image opens no vault, so it can still be removed. The answer says
// when a copy stays.
func TestRemoveImageSaysWhatStays(t *testing.T) {
	remove := func(s *Server) helperipc.Response {
		return s.Do(helperipc.Request{Op: helperipc.OpImageRemove, Name: "base"})
	}
	s, _ := restoredVault(t)
	if r := remove(s); r.Error != "" || !r.ImageKept {
		t.Fatalf("a build that a vault needs: %+v", r)
	}
	s, _ = restoredVault(t)
	if err := os.WriteFile(filepath.Join(s.cfg.ImagesDir, "base", "vmlinuz"), []byte("damaged"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := remove(s); r.Error != "" || r.ImageKept || keptBuilds(t, s) != 0 {
		t.Fatalf("a damaged build: %+v", r)
	}
}
