package helper

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"scuro/internal/imagesig"
	"strings"
	"testing"
	"time"

	"scuro/internal/helperipc"
	"scuro/internal/imagework"
)

func reconcileFixture(t *testing.T) (*Server, string) {
	t.Helper()
	s := testServer(t)
	s.cfg.ImageKeysDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(s.cfg.ImageKeysDir, "test.pub"), imagesig.MarshalPublic(testKey.pub), 0644); err != nil {
		t.Fatal(err)
	}
	writeImage(t, s.cfg.ImagesDir, releaseManifest("2"))
	d, err := imagework.Create(s.cfg.ImagesDir, imagework.Record{Version: 1, Kind: imagework.Stage, Image: "base", Phase: "copying"}, false)
	if err != nil {
		t.Fatal(err)
	}
	writeImage(t, d.Path, releaseManifest("1"))
	data, _ := os.ReadFile(filepath.Join(s.cfg.ImagesDir, "base/manifest.json"))
	if err := d.Committing(fmt.Sprintf("sha256:%x", sha256.Sum256(data))); err != nil {
		t.Fatal(err)
	}
	d.Close()
	if err := RaiseMinRelease(s.cfg.MinReleaseDir, "base", 1, false); err != nil {
		t.Fatal(err)
	}
	return s, d.Path
}

func TestReconcileDoesNotDependOnVMControlOrPinRecoveryMutex(t *testing.T) {
	s, _ := reconcileFixture(t)
	s.imageWorkMu.Lock()
	defer s.imageWorkMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	done := make(chan helperipc.Response, 1)
	go func() { done <- s.reconcileImages("base") }()
	select {
	case r := <-done:
		if r.Error != "" {
			t.Fatal(r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reconciliation blocked on VM-control/pin recovery mutex")
	}
}

func TestReconcileSignedPublicationAndIdempotentHistory(t *testing.T) {
	s, stage := reconcileFixture(t)
	for i := 0; i < 2; i++ {
		r := s.Do(helperipc.Request{Op: helperipc.OpImageReconcile, Image: "base"})
		if r.Error != "" || len(r.ImageRecovery) != 1 || r.ImageRecovery[0].State != "reconciled" || !strings.Contains(r.ImageRecovery[0].Reason, "is complete") {
			t.Fatal(r)
		}
		if min, err := ReadMinRelease(s.cfg.MinReleaseDir, "base", false); err != nil || min != 2 {
			t.Fatal(min, err)
		}
		if data, err := os.ReadFile(filepath.Join(stage, "base/manifest.json")); err != nil || string(data) != releaseManifest("1") {
			t.Fatal("original lost", err)
		}
	}
	// Ordinary recovery must still keep the original after reconciliation.
	if r := s.recoverImages("base"); r.Error != "" || len(r.ImageRecovery) != 1 || r.ImageRecovery[0].State != "retained" {
		t.Fatal(r)
	}
}

func TestReconcileRechecksTrustAndRejectsDamagedOrConflictingState(t *testing.T) {
	for _, mode := range []string{"revoked trust", "installed kernel", "original signature", "newer floor", "unsafe metadata", "wrong image"} {
		t.Run(mode, func(t *testing.T) {
			s, stage := reconcileFixture(t)
			switch mode {
			case "revoked trust":
				os.Remove(filepath.Join(s.cfg.ImageKeysDir, "test.pub"))
			case "installed kernel":
				os.WriteFile(filepath.Join(s.cfg.ImagesDir, "base/vmlinuz"), []byte("bad"), 0644)
			case "original signature":
				os.WriteFile(filepath.Join(stage, "base/manifest.sig"), []byte("bad"), 0644)
			case "newer floor":
				RaiseMinRelease(s.cfg.MinReleaseDir, "base", 3, false)
			case "unsafe metadata":
				os.Chmod(filepath.Join(stage, ".lease"), 0666)
			case "wrong image":
				os.Rename(filepath.Join(s.cfg.ImagesDir, "base"), filepath.Join(s.cfg.ImagesDir, "other"))
			}
			before, err := ReadMinRelease(s.cfg.MinReleaseDir, "base", false)
			if err != nil {
				t.Fatal(err)
			}
			r := s.Do(helperipc.Request{Op: helperipc.OpImageReconcile, Image: "base"})
			if r.Error == "" || len(r.ImageRecovery) != 1 || r.ImageRecovery[0].State != "retained" {
				t.Fatal(r)
			}
			after, _ := ReadMinRelease(s.cfg.MinReleaseDir, "base", false)
			if after != before {
				t.Fatal("floor changed", before, after)
			}
			if _, err := os.Stat(filepath.Join(stage, "base/root.raw")); err != nil {
				t.Fatal("original removed", err)
			}
		})
	}
}

func TestReconcileRejectsUnscopedOrStrayRequests(t *testing.T) {
	s := testServer(t)
	for _, r := range []helperipc.Request{
		{Op: helperipc.OpImageReconcile},
		{Op: helperipc.OpImageReconcile, Image: "../base"},
		{Op: helperipc.OpImageReconcile, Image: "base", Name: "base"},
		{Op: helperipc.OpImageReconcile, Image: "base", Force: true},
	} {
		if s.Do(r).Error == "" {
			t.Fatal("accepted", r)
		}
	}
}
