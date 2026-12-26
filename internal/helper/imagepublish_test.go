package helper

import (
	"archive/tar"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"scuro/internal/imagepublish"
	"scuro/internal/imagesig"
	"scuro/internal/policy"
)

func TestPinnedNativeImageSurvivesAtomicReplacement(t *testing.T) {
	images := t.TempDir()
	writeImage(t, images, releaseManifest("1"))
	keys := []imagesig.PublicKey{testKey.pub}
	img, err := LoadImage(images, "base", false, keys)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := pinNativeImage(images, "base", filepath.Join(t.TempDir(), "vm-demo"), img, false)
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Remove()
	oldRoot, err := os.ReadFile(img.Root)
	if err != nil {
		t.Fatal(err)
	}
	// A second, independently signed generation uses a distinguishable root.
	source := t.TempDir()
	writeImage(t, source, releaseManifest("2"))
	if err := os.WriteFile(filepath.Join(source, "base/root.raw"), []byte("new-root-inode"), 0o644); err != nil {
		t.Fatal(err)
	}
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
	floor := uint64(1)
	p := imagepublish.Publisher{ImagesDir: images, Name: "base", Validate: func(parent, name string) (uint64, error) {
		i, err := LoadImage(parent, name, false, keys)
		if err != nil {
			return 0, err
		}
		return i.Release, nil
	}, Minimum: func() (uint64, error) { return floor, nil }, RaiseMinimum: func(r uint64) error { floor = r; return nil }}
	next, err := LoadImage(source, "base", false, keys)
	if err != nil {
		t.Fatal(err)
	}
	from, to, signer := img.ManifestDigest, next.ManifestDigest, next.Signer
	p.BeforeUpdate = func(stage string) (io.Closer, error) {
		return PinImageUpdate(images, stage, "base", from, to, signer, false, keys)
	}
	for _, value := range []*string{&from, &to, &signer} {
		save := *value
		*value = "changed"
		if committed, err := p.Publish(bytes.NewReader(b.Bytes())); err == nil || committed || floor != 1 {
			t.Fatal("stale approval installed")
		}
		*value = save
	}
	if committed, err := p.Publish(&b); err != nil || !committed {
		t.Fatalf("publication: %v %v", committed, err)
	}
	if got, _ := os.ReadFile(img.Root); !bytes.Equal(got, oldRoot) {
		t.Fatal("running VM root changed")
	}
	if err := pin.Remove(); err != nil {
		t.Fatal(err)
	}
	s := testServer(t)
	s.cfg.ImagesDir = images
	prev, err := s.loadVaultBootImage("base", from, keys)
	if err != nil || prev.Release != 1 || floor != 2 {
		t.Fatalf("retained boot: %v floor %d", err, floor)
	}
	if err := RaiseMinRelease(s.cfg.MinReleaseDir, "base", floor, false); err != nil {
		t.Fatal(err)
	}
	pol := &policy.Policy{Name: "demo"}
	if _, err := s.checkBootRelease(pol, "base", prev, true, false); err == nil || !strings.Contains(err.Error(), "scuro vault upgrade demo") {
		t.Fatalf("normal boot of retained build: %v", err)
	}
	if _, err := s.checkBootRelease(pol, "base", prev, true, true); err != nil {
		t.Fatalf("reseal: %v", err)
	}
	fresh, err := LoadImage(images, "base", false, keys)
	if err != nil || fresh.Release != 2 || !strings.Contains(fresh.Root, "base") {
		t.Fatalf("fresh=%+v %v", fresh, err)
	}
	if got, _ := os.ReadFile(fresh.Root); string(got) != "new-root-inode" {
		t.Fatalf("new generation missing: %q", got)
	}
}

func TestConcurrentReleaseRecordsNeverDecrease(t *testing.T) {
	dir := t.TempDir()
	var wg sync.WaitGroup
	for r := uint64(1); r <= 32; r++ {
		wg.Add(1)
		go func(r uint64) {
			defer wg.Done()
			if err := RaiseMinRelease(dir, "base", r, false); err != nil {
				t.Error(err)
			}
		}(r)
	}
	wg.Wait()
	n, err := ReadMinRelease(dir, "base", false)
	if err != nil || n != 32 {
		t.Fatalf("floor=%d %v", n, err)
	}
}
