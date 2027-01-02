package helper

import (
	"archive/tar"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/imagepublish"
	"scuro/internal/imagesig"
	"scuro/internal/imagework"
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

// Only the reviewed build is replaced, by one with the reviewed signature, and a
// vault keeps it.
func TestCheckReplaced(t *testing.T) {
	s, img := restoredVault(t)
	_, private, err := imagesig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	other, err := imagesig.ParsePrivate(private)
	if err != nil {
		t.Fatal(err)
	}
	keys := []imagesig.PublicKey{testKey.pub, other.Public()}
	stage := t.TempDir()
	writeImage(t, stage, releaseManifest("2"))
	signedBy := func(dir, manifest string, k *imagesig.PrivateKey) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "base", "manifest.sig"), imagesig.Sign(k, "base", []byte(manifest)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	check := func(from string) error {
		return CheckReplaced(s.cfg.ImagesDir, stage, s.cfg.VaultDir, "base", from, testKey.pub.ID, false, keys)
	}
	refused := func(what, says string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), says) || keptBuilds(t, s) != 0 {
			t.Fatalf("%s: %v, %d kept", what, err, keptBuilds(t, s))
		}
	}
	refused("another build", "another build", check("sha256:"+strings.Repeat("0", 64)))
	// Another trusted key can sign the same manifest.
	signedBy(s.cfg.ImagesDir, releaseManifest("1"), other)
	refused("the installed build has another signer", "signing key", check(img.ManifestDigest))
	signedBy(s.cfg.ImagesDir, releaseManifest("1"), testKey.priv)
	signedBy(stage, releaseManifest("2"), other)
	refused("the new build has another signer", "signing key", check(img.ManifestDigest))
	signedBy(stage, releaseManifest("2"), testKey.priv)
	if err := check(img.ManifestDigest); err != nil || keptBuilds(t, s) != 1 {
		t.Fatalf("the reviewed build: %v, %d kept", err, keptBuilds(t, s))
	}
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

// An image with another name can have the same manifest. Its signature is for
// that name, so a kept copy of it does not open the vault.
func TestSameManifestUnderAnotherName(t *testing.T) {
	keys := []imagesig.PublicKey{testKey.pub}
	for way, change := range map[string]func(*Server) error{
		"replace": func(s *Server) error { return replaceImage(t, s, releaseManifest("2")) },
		"sign":    signAgain,
		"remove":  removeInstalled,
	} {
		t.Run(way, func(t *testing.T) {
			s, img := restoredVault(t)
			other := filepath.Join(s.cfg.ImagesDir, "other")
			if err := os.CopyFS(other, os.DirFS(filepath.Join(s.cfg.ImagesDir, "base"))); err != nil {
				t.Fatal(err)
			}
			sig := imagesig.Sign(testKey.priv, "other", []byte(releaseManifest("1")))
			if err := os.WriteFile(filepath.Join(other, "manifest.sig"), sig, 0o644); err != nil {
				t.Fatal(err)
			}
			build, err := LoadImage(s.cfg.ImagesDir, "other", false, keys)
			if err != nil || build.ManifestDigest != img.ManifestDigest {
				t.Fatalf("the two images differ: %v", err)
			}
			pin, err := keepBuild(s.cfg.ImagesDir, "other", build, false)
			if err != nil {
				t.Fatal(err)
			}
			pin.Close()
			// The publisher has no trust now, and gets it back later.
			trusted := filepath.Join(s.cfg.ImageKeysDir, "test.pub")
			if way == "remove" {
				if err := os.Rename(trusted, trusted+".off"); err != nil {
					t.Fatal(err)
				}
			}
			if err := change(s); err != nil {
				t.Fatal(err)
			}
			if _, err := s.loadVaultBootImage("base", img.ManifestDigest, keys); err != nil {
				t.Fatalf("the vault has lost its build: %v", err)
			}
			if _, err := s.loadVaultBootImage("other", img.ManifestDigest, keys); err != nil {
				t.Fatalf("the other image has lost its build: %v", err)
			}
		})
	}
}

// The VM of an image build leaves no copy of a build for its own vault, because
// that vault is deleted next. It still leaves one for the vault of another VM.
func TestBuildVMLeavesNoKeptBuild(t *testing.T) {
	s, img := restoredVault(t)
	pin := func() *imagework.Dir {
		t.Helper()
		d, err := pinNativeImage(s.cfg.ImagesDir, "base", filepath.Join(s.cfg.CgroupRoot, "scuro-test-none", "build"), img, false)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	s.releaseImagePin(pin(), "vlt")
	if n := keptBuilds(t, s); n != 0 {
		t.Fatalf("%d builds stay for a vault that is deleted", n)
	}
	var err error
	if img, err = LoadImage(s.cfg.ImagesDir, "base", false, []imagesig.PublicKey{testKey.pub}); err != nil {
		t.Fatal(err)
	}
	s.releaseImagePin(pin(), "scuro-builder-1")
	if n := keptBuilds(t, s); n != 1 {
		t.Fatalf("%d builds stay for the vault of another VM", n)
	}
}

// VMs that stop leave one copy of a build that a vault needs. It depends on the
// vault only, so it also goes after a restart of the host.
func TestStoppedVMsLeaveOneKeptBuild(t *testing.T) {
	keys := []imagesig.PublicKey{testKey.pub}
	s, img := restoredVault(t)
	pin := func(vm string) *imagework.Dir {
		t.Helper()
		build, err := s.loadVaultBootImage("base", img.ManifestDigest, keys)
		if err != nil {
			t.Fatal(err)
		}
		d, err := pinNativeImage(s.cfg.ImagesDir, "base", filepath.Join(s.cfg.CgroupRoot, "scuro-test-none", vm), build, false)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	first, second := pin("one"), pin("two")
	s.releaseImagePin(first, "")
	if !imagework.IsKept(first.Path, false) || keptBuilds(t, s) != 2 {
		t.Fatalf("%d builds after the first stop", keptBuilds(t, s))
	}
	s.releaseImagePin(second, "")
	s.releaseImagePin(pin("three"), "")
	if _, err := os.Stat(second.Path); err == nil || keptBuilds(t, s) != 1 {
		t.Fatalf("%d builds after all stops", keptBuilds(t, s))
	}
	if err := replaceImage(t, s, releaseManifest("2")); err != nil || keptBuilds(t, s) != 1 {
		t.Fatalf("%d builds after the new image: %v", keptBuilds(t, s), err)
	}
	if r := s.recoverImages(""); r.Error != "" || keptBuilds(t, s) != 1 {
		t.Fatalf("cleanup removed a build that a vault needs: %+v", r)
	}
	if _, err := s.loadVaultBootImage("base", img.ManifestDigest, keys); err != nil {
		t.Fatal(err)
	}
	setVaultBuild(t, s, "sha256:"+strings.Repeat("0", 64))
	if r := s.recoverImages(""); r.Error != "" || keptBuilds(t, s) != 0 {
		t.Fatalf("cleanup left a build that no vault needs: %+v", r)
	}
}

// VMs start and stop while the image is replaced. No start loses its build
// between the search and the link, and the vault can always open.
func TestStartsStopsAndNewImages(t *testing.T) {
	keys := []imagesig.PublicKey{testKey.pub}
	s, img := restoredVault(t)
	var wg sync.WaitGroup
	for vm := range 4 {
		wg.Go(func() {
			for range 40 {
				s.pinUse.RLock()
				build, err := s.loadVaultBootImage("base", img.ManifestDigest, keys)
				if err != nil {
					s.pinUse.RUnlock()
					t.Error(err)
					return
				}
				d, err := pinNativeImage(s.cfg.ImagesDir, "base", filepath.Join(s.cfg.CgroupRoot, "scuro-test-none", fmt.Sprint(vm)), build, false)
				s.pinUse.RUnlock()
				if err != nil {
					t.Error(err)
					return
				}
				s.releaseImagePin(d, "")
			}
		})
	}
	for release := 2; release < 12; release++ {
		if err := replaceImage(t, s, releaseManifest(fmt.Sprint(release))); err != nil {
			t.Error(err)
		}
	}
	wg.Wait()
	if _, err := s.loadVaultBootImage("base", img.ManifestDigest, keys); err != nil {
		t.Fatal(err)
	}
}
