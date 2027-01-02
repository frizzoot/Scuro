package helper

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
	"scuro/internal/policy"
)

func releaseManifest(release string) string {
	return strings.Replace(goodManifest, `"version":2,`, `"version":3,"release":`+release+`,`, 1)
}

func TestLoadImageRelease(t *testing.T) {
	keys := []imagesig.PublicKey{testKey.pub}
	for m, want := range map[string]uint64{goodManifest: 0, releaseManifest("7"): 7} {
		d := t.TempDir()
		writeImage(t, d, m)
		img, err := LoadImage(d, "base", false, keys)
		if err != nil {
			t.Fatal(err)
		}
		if img.Release != want {
			t.Errorf("release %d, want %d", img.Release, want)
		}
	}
	for name, m := range map[string]string{
		"v3 without release": strings.Replace(goodManifest, `"version":2,`, `"version":3,`, 1),
		"v3 release 0":       releaseManifest("0"),
		"v3 release huge":    releaseManifest("9007199254740992"),
		"v2 with release":    strings.Replace(goodManifest, `"version":2,`, `"version":2,"release":5,`, 1),
		"v4":                 strings.Replace(releaseManifest("1"), `"version":3,`, `"version":4,`, 1),
	} {
		d := t.TempDir()
		writeImage(t, d, m)
		if _, err := LoadImage(d, "base", false, keys); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMinReleaseOnlyGoesUp(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "min-release")
	if n, err := ReadMinRelease(dir, "base", false); err != nil || n != 0 {
		t.Fatalf("missing dir: %d %v", n, err)
	}
	for _, r := range []uint64{3, 9, 4, 0} {
		if err := RaiseMinRelease(dir, "base", r, false); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := ReadMinRelease(dir, "base", false); err != nil || n != 9 {
		t.Fatalf("got %d %v, want 9", n, err)
	}
	if n, _ := ReadMinRelease(dir, "other", false); n != 0 {
		t.Errorf("other image: %d", n)
	}
	if _, err := ReadMinRelease(dir, "../x", false); err == nil {
		t.Error("bad name accepted")
	}
	// A record that cannot be read refuses rather than reading as 0.
	os.WriteFile(filepath.Join(dir, "junk"), []byte("lots\n"), 0o644)
	if _, err := ReadMinRelease(dir, "junk", false); err == nil {
		t.Error("garbage record read as a number")
	}
	os.WriteFile(filepath.Join(dir, "loose"), []byte("1\n"), 0o666)
	os.Chmod(filepath.Join(dir, "loose"), 0o666)
	if _, err := ReadMinRelease(dir, "loose", false); err == nil {
		t.Error("world-writable record accepted")
	}
}

func TestRollbackCheck(t *testing.T) {
	cases := []struct {
		release, min uint64
		mode         string
		hostOff      bool
		ok           bool
	}{
		{5, 5, "", false, true},  // same release again
		{6, 5, "", false, true},  // newer
		{4, 5, "", false, false}, // rollback
		{0, 0, "", false, true},  // old manifest, nothing seen yet
		{0, 3, "", false, false}, // old manifest replayed after a newer one
		{4, 5, policy.RollbackOff, false, true},
		{4, 5, "", true, true},
		{4, 5, policy.RollbackRequired, true, false}, // policy beats the host opt-out
		{0, 0, policy.RollbackRequired, false, false},
		{6, 5, policy.RollbackRequired, true, true},
	}
	for _, c := range cases {
		err := RollbackCheck("base", c.release, c.min, c.mode, c.hostOff)
		if (err == nil) != c.ok {
			t.Errorf("%+v: err=%v", c, err)
		}
	}
}

func TestImagesShowsReleaseAndRollback(t *testing.T) {
	s := testServer(t)
	keyDir := t.TempDir()
	os.Chmod(keyDir, 0o755) // TempDir follows the umask; a 002 umask would make it group-writable
	pubF := string(imagesig.MarshalPublic(testKey.pub))
	os.WriteFile(filepath.Join(keyDir, "test.pub"), []byte(pubF), 0o644)
	s.cfg.ImageKeysDir = keyDir
	writeImage(t, s.cfg.ImagesDir, releaseManifest("4"))

	get := func() helperipc.ImageInfo {
		r := s.Do(helperipc.Request{Op: helperipc.OpImages})
		if r.Error != "" || len(r.Images) != 1 {
			t.Fatalf("got %+v", r)
		}
		return r.Images[0]
	}
	if im := get(); im.Error != "" || im.Release != 4 || im.MinRelease != 0 {
		t.Fatalf("got %+v", im)
	}
	RaiseMinRelease(s.cfg.MinReleaseDir, "base", 6, false)
	if im := get(); !strings.Contains(im.Error, "rollback") || im.MinRelease != 6 {
		t.Fatalf("rolled-back image listed as %+v", im)
	}
	s.cfg.AllowImageRollback = true
	if im := get(); im.Error != "" {
		t.Fatalf("host opt-out: %+v", im)
	}
}

func TestStartRefusesRollback(t *testing.T) {
	s := testServer(t)
	keyDir := t.TempDir()
	os.Chmod(keyDir, 0o755) // TempDir follows the umask; a 002 umask would make it group-writable
	os.WriteFile(filepath.Join(keyDir, "test.pub"), imagesig.MarshalPublic(testKey.pub), 0o644)
	s.cfg.ImageKeysDir = keyDir
	writeImage(t, s.cfg.ImagesDir, releaseManifest("2"))
	RaiseMinRelease(s.cfg.MinReleaseDir, "base", 3, false)
	r := s.Do(helperipc.Request{Op: helperipc.OpStart, Policy: cpuPolicy, Image: "base"})
	if !strings.Contains(r.Error, "rollback") {
		t.Fatalf("start of an older release: %q", r.Error)
	}
}

// A start can name the build that was checked before it.
func TestStartRefusesAReplacedImage(t *testing.T) {
	s := testServer(t)
	keyDir := t.TempDir()
	os.Chmod(keyDir, 0o755)
	os.WriteFile(filepath.Join(keyDir, "test.pub"), imagesig.MarshalPublic(testKey.pub), 0o644)
	s.cfg.ImageKeysDir = keyDir
	writeImage(t, s.cfg.ImagesDir, releaseManifest("2"))
	checked := s.Do(helperipc.Request{Op: helperipc.OpImages}).Images[0].Manifest
	start := func(manifest string) string {
		return s.Do(helperipc.Request{Op: helperipc.OpStart, Policy: cpuPolicy, Image: "base", ExpectedManifest: manifest}).Error
	}
	const replaced = "was replaced after it was checked"
	if got := start(checked); got == "" || strings.Contains(got, replaced) { // this host cannot run it
		t.Errorf("the checked build: %q", got)
	}
	if got := start("sha256:" + strings.Repeat("a", 64)); !strings.Contains(got, replaced) {
		t.Errorf("another build: %q", got)
	}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func TestReleaseRecordFailureFailsClosedWhenRequired(t *testing.T) {
	boom := errors.New("disk full")
	if err := releaseRecordError("base", policy.RollbackRequired, boom); !errors.Is(err, boom) {
		t.Errorf("required: got %v, want the start refused", err)
	}
	for _, mode := range []string{"", policy.RollbackOff} {
		if err := releaseRecordError("base", mode, boom); err != nil {
			t.Errorf("mode %q: got %v, want only a warning", mode, err)
		}
	}
}

func TestMinReleaseReadableUnderPrivateUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	dir := filepath.Join(t.TempDir(), "min")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := RaiseMinRelease(dir, "base", 2, false); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(dir, "base"))
	if err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v, want 0644 (the signer reads this file): %v", st.Mode().Perm(), err)
	}
}

func TestScopedPublisherRequiresVerifiedCurrentRelease(t *testing.T) {
	s := testServer(t)
	s.cfg.ImageKeysDir = t.TempDir()
	key := filepath.Join(s.cfg.ImageKeysDir, "test.pub")
	writeImage(t, s.cfg.ImagesDir, releaseManifest("3"))
	for _, scope := range []string{"other", "base"} {
		if err := os.WriteFile(key, append(imagesig.MarshalPublic(testKey.pub), []byte("scope "+scope+"\n")...), 0644); err != nil {
			t.Fatal(err)
		}
		v, err := s.verifyPublisher("base")
		if scope == "other" {
			if err == nil || v != nil {
				t.Fatal("accepted wrong scope")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		k, err := imagesig.ParsePublic([]byte(v.PublicKey))
		if err != nil || k.ID != testKey.pub.ID || v.Signer != k.ID || !k.Allows("base") || k.Allows("base-2") {
			t.Fatalf("invalid export: %v", err)
		}
	}
	if err := RaiseMinRelease(s.cfg.MinReleaseDir, "base", 4, false); err != nil {
		t.Fatal(err)
	}
	if v, err := s.verifyPublisher("base"); err == nil || v != nil {
		t.Fatal("exported a rolled-back signer")
	}
}
