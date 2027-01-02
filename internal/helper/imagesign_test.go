package helper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/imagesig"
)

func TestSignImage(t *testing.T) {
	s := testServer(t)
	pubF, privF, _ := imagesig.Generate()
	priv, _ := imagesig.ParsePrivate(privF)
	keys := t.TempDir()
	os.Chmod(keys, 0o755)
	os.WriteFile(filepath.Join(keys, "me.pub"), pubF, 0o644)
	s.cfg.ImageKeysDir = keys
	writeImage(t, s.cfg.ImagesDir, goodManifest) // installs "base", release none
	os.MkdirAll(s.cfg.MinReleaseDir, 0o755)
	os.Chmod(s.cfg.MinReleaseDir, 0o755)

	next := func(release string) []byte {
		m := strings.Replace(goodManifest, `"version":2,`, `"version":3,"release":`+release+`,`, 1)
		return []byte(m)
	}
	sign := func(name string, m []byte) error { return s.signImage(name, m, imagesig.Sign(priv, name, m)) }

	// A key the helper does not trust.
	m := next("1")
	_, otherPrivF, _ := imagesig.Generate()
	otherPriv, _ := imagesig.ParsePrivate(otherPrivF)
	if err := s.signImage("base", m, imagesig.Sign(otherPriv, "base", m)); err == nil {
		t.Error("untrusted signature accepted")
	}
	// Signed for another name.
	if err := s.signImage("base", m, imagesig.Sign(priv, "gpu", m)); err == nil {
		t.Error("signature for another name accepted")
	}
	// Describes a different image.
	if err := sign("base", []byte(strings.Replace(string(m), `"version":3,`, `"version":3,"programs":"arm64",`, 1))); err == nil || !strings.Contains(err.Error(), "does not describe") {
		t.Errorf("other programs: %v", err)
	}
	if err := sign("base", []byte(strings.Replace(string(m), `"version":3,`, `"version":3,"inventory_sha256":"`+strings.Repeat("ab", 32)+`",`, 1))); err == nil || !strings.Contains(err.Error(), "does not describe") {
		t.Fatalf("re-sign changed inventory claim: %v", err)
	}
	if err := sign("base", []byte(strings.Replace(string(m), `"data_blocks":10`, `"data_blocks":11`, 1))); err == nil || !strings.Contains(err.Error(), "does not describe") {
		t.Errorf("changed verity: %v", err)
	}
	// Kernel hash that does not match the file.
	if err := sign("base", []byte(strings.Replace(string(m), kernelHash, strings.Repeat("0", 64), 1))); err == nil || !strings.Contains(err.Error(), "kernel on disk") {
		t.Errorf("bad kernel hash: %v", err)
	}
	if err := sign("nothere", m); err == nil {
		t.Error("missing image accepted")
	}
	if err := sign("../base", m); err == nil {
		t.Error("path in name accepted")
	}

	if err := sign("base", m); err != nil {
		t.Fatal(err)
	}
	keysList, _ := LoadTrustedKeys(keys, false)
	img, err := LoadImage(s.cfg.ImagesDir, "base", false, keysList)
	if err != nil || img.Release != 1 {
		t.Fatalf("signed image does not load: %v %+v", err, img)
	}
	if n, _ := ReadMinRelease(s.cfg.MinReleaseDir, "base", false); n != 1 {
		t.Errorf("minimum release %d", n)
	}
	// Same release again is not newer.
	if err := sign("base", m); err == nil {
		t.Error("equal release accepted")
	}
	if err := s.updateImageSignature("base", m, imagesig.Sign(priv, "base", m), true); err != nil {
		t.Fatal("exact-manifest signature refresh failed", err)
	}
	if state, err := os.ReadFile(filepath.Join(s.cfg.ImagesDir, "base", "manifest.json")); err != nil || string(state) != string(m) {
		t.Fatal("signature refresh changed the manifest bytes", err)
	}
	if n, _ := ReadMinRelease(s.cfg.MinReleaseDir, "base", false); n != 1 {
		t.Fatal("signature refresh changed the release floor", n)
	}
	if err := s.updateImageSignature("base", next("2"), imagesig.Sign(priv, "base", next("2")), true); err == nil {
		t.Fatal("signature refresh accepted a replacement manifest")
	}
	if err := sign("base", next("2")); err != nil {
		t.Errorf("newer release: %v", err)
	}
}

func TestSignImageScopedKey(t *testing.T) {
	s := testServer(t)
	pubF, privF, _ := imagesig.Generate()
	priv, _ := imagesig.ParsePrivate(privF)
	keys := t.TempDir()
	os.Chmod(keys, 0o755)
	os.WriteFile(filepath.Join(keys, "acme.pub"), append(pubF, []byte("scope acme-*\n")...), 0o644)
	s.cfg.ImageKeysDir = keys
	writeImage(t, s.cfg.ImagesDir, goodManifest) // "base"
	os.MkdirAll(s.cfg.MinReleaseDir, 0o755)
	os.Chmod(s.cfg.MinReleaseDir, 0o755)
	m := []byte(strings.Replace(goodManifest, `"version":2,`, `"version":3,"release":1,`, 1))
	err := s.signImage("base", m, imagesig.Sign(priv, "base", m))
	if err == nil || !strings.Contains(err.Error(), "trusted only for") {
		t.Errorf("a key scoped to acme-* signed over base: %v", err)
	}
	if n, _ := ReadMinRelease(s.cfg.MinReleaseDir, "base", false); n != 0 {
		t.Errorf("the release floor moved to %d", n)
	}
}

func (s *Server) signImage(name string, manifest, sig []byte) error {
	return s.updateImageSignature(name, manifest, sig, false)
}
