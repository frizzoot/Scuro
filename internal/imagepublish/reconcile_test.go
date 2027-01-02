package imagepublish

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"scuro/internal/imagework"
)

func manifestDigest(t *testing.T, dir, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(data))
}

func TestReconcileHoldsThePublicationLockAcrossValidationAndFloorWrite(t *testing.T) {
	p, floor := testPublisher(t)
	publish(t, p, 1)
	p.RaiseMinimum = func(uint64) error { return errors.New("interrupted") }
	p.Publish(bytes.NewReader(nativeBundle(t, 2, nil)))
	stages, _ := filepath.Glob(filepath.Join(p.ImagesDir, ".install-*"))
	stage := stages[0]
	intent := manifestDigest(t, p.ImagesDir, p.Name)
	checkLocked := func() {
		t.Helper()
		f, err := os.OpenFile(filepath.Join(p.ImagesDir, ".locks", p.Name), os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != syscall.EWOULDBLOCK {
			t.Fatal("publication lock not held", err)
		}
	}
	validate := p.Validate
	p.Validate = func(parent, name string) (uint64, error) { checkLocked(); return validate(parent, name) }
	p.RaiseMinimum = func(r uint64) error { checkLocked(); *floor = r; return nil }
	if _, err := p.Reconcile(stage, intent); err != nil {
		t.Fatal(err)
	}
}

func TestReconcilePublicationOutcomesAndRetry(t *testing.T) {
	for _, before := range []bool{false, true} {
		for _, replacement := range []bool{false, true} {
			t.Run(fmt.Sprintf("before=%v/replacement=%v", before, replacement), func(t *testing.T) {
				p, floor := testPublisher(t)
				if replacement {
					publish(t, p, 1)
				}
				var stage string
				if before {
					d, err := imagework.Create(p.ImagesDir, imagework.Record{Version: 1, Kind: imagework.Stage, Image: p.Name, Phase: "copying"}, false)
					if err != nil {
						t.Fatal(err)
					}
					candidate := p
					candidate.ImagesDir = d.Path
					candidate.Minimum = func() (uint64, error) { return 0, nil }
					candidate.RaiseMinimum = func(uint64) error { return nil }
					publish(t, candidate, 2)
					if err := d.Committing(manifestDigest(t, d.Path, p.Name)); err != nil {
						t.Fatal(err)
					}
					stage = d.Path
					d.Close()
				} else {
					raise := p.RaiseMinimum
					p.RaiseMinimum = func(uint64) error { return errors.New("floor unavailable") }
					if committed, err := p.Publish(bytes.NewReader(nativeBundle(t, 2, nil))); !committed || err == nil {
						t.Fatal(committed, err)
					}
					p.RaiseMinimum = raise
					paths, _ := filepath.Glob(filepath.Join(p.ImagesDir, ".install-*"))
					stage = paths[0]
				}
				parent := p.ImagesDir
				if before {
					parent = stage
				}
				intent := manifestDigest(t, parent, p.Name)
				// Preserve every artifact's inode and contents, not only manifests.
				infos := map[string]os.FileInfo{}
				contents := map[string][]byte{}
				for _, root := range []string{stage, p.ImagesDir} {
					for _, name := range []string{"manifest.json", "manifest.sig", "vmlinuz", "root.raw"} {
						path := filepath.Join(root, p.Name, name)
						if info, err := os.Stat(path); err == nil {
							infos[path] = info
							contents[path], _ = os.ReadFile(path)
						}
					}
				}
				for attempt := 0; attempt < 2; attempt++ {
					msg, err := p.Reconcile(stage, intent)
					if err != nil {
						t.Fatal(err)
					}
					want := "is complete"
					if before {
						want = "did not replace the installed image"
					}
					if !strings.Contains(msg, want) {
						t.Fatal(msg)
					}
				}
				wantFloor := uint64(2)
				if before {
					wantFloor = 0
					if replacement {
						wantFloor = 1
					}
				}
				if *floor != wantFloor {
					t.Fatal("wrong release history", *floor, wantFloor)
				}
				for path, info := range infos {
					now, err := os.Stat(path)
					data, rerr := os.ReadFile(path)
					if err != nil || rerr != nil || !os.SameFile(info, now) || !bytes.Equal(contents[path], data) {
						t.Fatal("bundle changed", path, err, rerr)
					}
				}
			})
		}
	}
}

func TestReconcileRefusesUncertainStateAndRetainsOnFloorFailure(t *testing.T) {
	for _, mode := range []string{"other intent", "newer floor", "corrupt original", "corrupt installed", "both intended", "floor failure", "floor no-op"} {
		t.Run(mode, func(t *testing.T) {
			p, floor := testPublisher(t)
			publish(t, p, 1)
			p.RaiseMinimum = func(uint64) error { return errors.New("floor unavailable") }
			p.Publish(bytes.NewReader(nativeBundle(t, 2, nil)))
			paths, _ := filepath.Glob(filepath.Join(p.ImagesDir, ".install-*"))
			stage := paths[0]
			intent := manifestDigest(t, p.ImagesDir, p.Name)
			switch mode {
			case "floor no-op":
				p.RaiseMinimum = func(uint64) error { return nil }
			case "other intent":
				intent = "sha256:" + strings.Repeat("a", 64)
			case "newer floor":
				*floor = 3
			case "corrupt original":
				os.WriteFile(filepath.Join(stage, p.Name, "manifest.sig"), []byte("bad"), 0600)
			case "corrupt installed":
				os.WriteFile(filepath.Join(p.ImagesDir, p.Name, "vmlinuz"), []byte("bad"), 0600)
			case "both intended":
				for _, n := range []string{"manifest.json", "manifest.sig", "vmlinuz", "root.raw"} {
					b, _ := os.ReadFile(filepath.Join(p.ImagesDir, p.Name, n))
					os.WriteFile(filepath.Join(stage, p.Name, n), b, 0600)
				}
			}
			before := *floor
			if msg, err := p.Reconcile(stage, intent); err == nil {
				t.Fatal("uncertain state accepted", msg)
			}
			if *floor != before {
				t.Fatal("release history changed")
			}
			if _, err := os.Stat(filepath.Join(stage, p.Name, "root.raw")); err != nil {
				t.Fatal("original discarded", err)
			}
		})
	}
}
