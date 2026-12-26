package helper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/helperipc"
)

func TestRemoveImage(t *testing.T) {
	s := testServer(t)
	dir := filepath.Join(s.cfg.ImagesDir, "old")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "manifest.json"), []byte("{}"), 0o644)
	os.MkdirAll(s.cfg.MinReleaseDir, 0o755)
	os.WriteFile(filepath.Join(s.cfg.MinReleaseDir, "old"), []byte("3\n"), 0o644)

	for _, bad := range []string{"../images", "A b", ""} {
		if _, err := s.removeImage(bad, ""); err == nil {
			t.Errorf("bad name %q accepted", bad)
		}
	}
	if _, err := s.removeImage("missing", ""); err == nil || !strings.Contains(err.Error(), "no image named") {
		t.Errorf("missing image: %v", err)
	}
	s.vms["vm1"] = &running{info: helperipc.VMInfo{Name: "vm1", Image: "old"}}
	if _, err := s.removeImage("old", ""); err == nil || !strings.Contains(err.Error(), "vm1") {
		t.Errorf("in use: %v", err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatal("image removed while in use")
	}
	delete(s.vms, "vm1")

	// A link is never followed.
	os.Symlink(t.TempDir(), filepath.Join(s.cfg.ImagesDir, "link"))
	if _, err := s.removeImage("link", ""); err == nil {
		t.Error("symlink removed")
	}

	if _, err := s.removeImage("old", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Error("image still there")
	}
	if _, err := os.Stat(filepath.Join(s.cfg.MinReleaseDir, "old")); err != nil {
		t.Error("minimum release must stay")
	}
}

// The list names each installed build, also one that cannot start, and a
// removal bound to a build deletes only that build.
func TestRemoveImageBoundToTheBuild(t *testing.T) {
	s := testServer(t)
	writeImage(t, s.cfg.ImagesDir, goodManifest)
	os.WriteFile(filepath.Join(s.cfg.ImagesDir, "base", "root.raw"), make([]byte, 64<<10), 0o644)
	os.MkdirAll(filepath.Join(s.cfg.ImagesDir, "empty"), 0o755)
	list := func() map[string]helperipc.ImageInfo {
		t.Helper()
		r := s.Do(helperipc.Request{Op: helperipc.OpImages})
		if r.Error != "" {
			t.Fatal(r.Error)
		}
		out := map[string]helperipc.ImageInfo{}
		for _, im := range r.Images {
			out[im.Name] = im
		}
		return out
	}
	first := list()["base"]
	if first.Error == "" {
		t.Fatal("the test needs an image that cannot start: no key is trusted here")
	}
	if len(first.Manifest) != len("sha256:")+64 || !strings.HasPrefix(first.Manifest, "sha256:") {
		t.Fatalf("manifest %q", first.Manifest)
	}
	if first.StoredBytes < 64<<10 {
		t.Errorf("stored bytes %d", first.StoredBytes)
	}
	if im := list()["empty"]; im.Manifest != "" || im.Error == "" {
		t.Errorf("an image without a manifest: %+v", im)
	}

	remove := func(name, manifest string) string {
		return s.Do(helperipc.Request{Op: helperipc.OpImageRemove, Name: name, ExpectedManifest: manifest}).Error
	}
	// Another build under the same name since the review.
	writeImage(t, s.cfg.ImagesDir, goodManifest+"\n")
	before := storageFiles(t, s.cfg.ImagesDir)
	if e := remove("base", first.Manifest); !strings.Contains(e, "not the build selected") {
		t.Errorf("another build: %q", e)
	}
	if e := remove("empty", first.Manifest); !strings.Contains(e, "cannot read the manifest") {
		t.Errorf("no manifest: %q", e)
	}
	if !sameFiles(before, storageFiles(t, s.cfg.ImagesDir)) {
		t.Fatal("a refused removal changed files")
	}
	second := list()["base"]
	if second.Manifest == first.Manifest {
		t.Fatal("two builds have the same digest")
	}
	if e := remove("base", second.Manifest); e != "" {
		t.Fatal(e)
	}
	if _, ok := list()["base"]; ok {
		t.Error("image still there")
	}
	if r := s.Do(helperipc.Request{Op: helperipc.OpImages, ExpectedManifest: first.Manifest}); r.Error == "" {
		t.Error("the digest was accepted with another op")
	}
}
