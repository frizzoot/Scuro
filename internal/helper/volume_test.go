package helper

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/imagesig"
	"scuro/internal/strictjson"
)

const goodVolume = `{"version":1,"verity":{"data_blocks":2,"root_hash":"` +
	"abababababababababababababababababababababababababababababababab" + `","salt":"cd"}}`

func writeVolume(t *testing.T, dir, name, manifest string) string {
	t.Helper()
	os.Chmod(dir, 0o755)
	d := filepath.Join(dir, name)
	os.MkdirAll(d, 0o755)
	os.WriteFile(filepath.Join(d, "manifest.json"), []byte(manifest), 0o644)
	os.WriteFile(filepath.Join(d, "manifest.sig"), imagesig.SignVolume(testKey.priv, name, []byte(manifest)), 0o644)
	os.WriteFile(filepath.Join(d, "volume.raw"), make([]byte, 3*4096), 0o644)
	return d
}

func TestLoadVolume(t *testing.T) {
	keys := []imagesig.PublicKey{testKey.pub}
	dir := t.TempDir()
	writeVolume(t, dir, "model", goodVolume)
	v, err := LoadVolume(dir, "model", "/models", false, keys)
	if err != nil {
		t.Fatal(err)
	}
	if v.Mount != "/models" || v.Verity.DataBlocks != 2 || filepath.Base(v.File) != "volume.raw" {
		t.Fatalf("got %+v", v)
	}
}

func TestLoadVolumeRejects(t *testing.T) {
	keys := []imagesig.PublicKey{testKey.pub}
	load := func(dir, name string) error {
		_, err := LoadVolume(dir, name, "/models", false, keys)
		return err
	}
	for _, name := range []string{"", "../x", "a/b", "UP", "a.b"} {
		if load(t.TempDir(), name) == nil {
			t.Errorf("bad name %q accepted", name)
		}
	}
	dir := t.TempDir()
	if load(dir, "missing") == nil {
		t.Error("missing volume accepted")
	}

	cases := map[string]func(d string){
		"edited manifest": func(d string) {
			os.WriteFile(filepath.Join(d, "manifest.json"), []byte(strings.Replace(goodVolume, "abab", "cdcd", 1)), 0o644)
		},
		"no signature": func(d string) { os.Remove(filepath.Join(d, "manifest.sig")) },
		"image signature": func(d string) {
			os.WriteFile(filepath.Join(d, "manifest.sig"), imagesig.Sign(testKey.priv, "model", []byte(goodVolume)), 0o644)
		},
		"other volume's signature": func(d string) {
			os.WriteFile(filepath.Join(d, "manifest.sig"), imagesig.SignVolume(testKey.priv, "other", []byte(goodVolume)), 0o644)
		},
		"truncated data":      func(d string) { os.Truncate(filepath.Join(d, "volume.raw"), 4096) },
		"group-writable data": func(d string) { os.Chmod(filepath.Join(d, "volume.raw"), 0o664) },
		"symlinked data": func(d string) {
			os.Remove(filepath.Join(d, "volume.raw"))
			os.Symlink("/etc/passwd", filepath.Join(d, "volume.raw"))
		},
	}
	for _, blocks := range []string{"3", "4503599627370495", "18446744073709551615"} { // the last two wrap around in bytes
		dir := t.TempDir()
		writeVolume(t, dir, "model", strings.Replace(goodVolume, `"data_blocks":2`, `"data_blocks":`+blocks, 1))
		if load(dir, "model") == nil {
			t.Errorf("%s blocks in a file of three: accepted", blocks)
		}
	}
	for name, mod := range cases {
		dir := t.TempDir()
		mod(writeVolume(t, dir, "model", goodVolume))
		if load(dir, "model") == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// Validly signed, but bad content.
	for name, m := range map[string]string{
		"unknown field": strings.Replace(goodVolume, `"version":1,`, `"version":1,"extra":1,`, 1),
		"version 2":     strings.Replace(goodVolume, `"version":1,`, `"version":2,`, 1),
		"no blocks":     strings.Replace(goodVolume, `"data_blocks":2`, `"data_blocks":0`, 1),
	} {
		dir := t.TempDir()
		writeVolume(t, dir, "model", m)
		if err := load(dir, "model"); err == nil || strictjson.IsNewer(err) != (name != "no blocks") {
			t.Errorf("%s: %v", name, err)
		}
	}

	// An untrusted key.
	dir = t.TempDir()
	writeVolume(t, dir, "model", goodVolume)
	pubF, _, _ := imagesig.Generate()
	other, _ := imagesig.ParsePublic(pubF)
	if _, err := LoadVolume(dir, "model", "/models", false, []imagesig.PublicKey{other}); err == nil {
		t.Error("untrusted key accepted")
	}
	var m volumeManifest
	if json.Unmarshal([]byte(goodVolume), &m) != nil || m.Verity.Salt != "cd" {
		t.Error("test manifest does not match the struct")
	}
}
