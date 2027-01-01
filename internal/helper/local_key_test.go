package helper

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/imagesig"
)

func TestScopedImageKey(t *testing.T) {
	for _, name := range []string{"root", "", ".", "../x", "x/y", "x\ny"} {
		if _, err := LocalKeyFile(name); err == nil {
			t.Errorf("accepted account %q", name)
		}
	}
	if file, err := LocalKeyFile("alex"); err != nil || file != "local-alex.pub" {
		t.Fatalf("destination %q, %v", file, err)
	}
	data, _, err := imagesig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	key, err := imagesig.ParsePublic(data)
	if err != nil {
		t.Fatal(err)
	}
	key.Scope = []string{"base", "local-*"}
	for _, scopes := range [][]string{nil, {""}, {"*"}, {"."}, {".."}, {"base", "base"}, {"base*"}, {"local*"}, {"local-a b"}, {"local-*x"}, {"local-\nscope other"}} {
		if _, err := ScopedImageKey(key, scopes); err == nil {
			t.Errorf("accepted %q", scopes)
		}
	}
	if _, err := ScopedImageKey(key, []string{"base", "local-dev-*"}); err != nil {
		t.Fatal(err)
	}
	key.VolumeOnly = true
	if _, err := ScopedImageKey(key, []string{"base"}); err == nil {
		t.Fatal("promoted a volume-only key")
	}
}

func TestInstallLocalKey(t *testing.T) {
	dir := t.TempDir()
	const file = "local-alex.pub"
	path := filepath.Join(dir, file)
	pub, priv, err := imagesig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{string(priv), string(pub), string(pub) + "scope *\n", string(pub) + "scope base\n# more\n",
		string(pub) + "scope base\nusage volume\n", string(pub) + "scope base\nscope base\n", strings.Repeat("x", imagesig.MaxKeyFile+1)} {
		if err := installLocalKey(dir, file, strings.NewReader(data)); err == nil {
			t.Fatal("accepted invalid helper input")
		}
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected destination: %v", err)
	}
	// Competing grants must never replace each other or expose a partial key.
	done := make(chan error, 2)
	for _, scope := range []string{"local-*", "workbench"} {
		go func() {
			done <- installLocalKey(dir, file, strings.NewReader(string(pub)+"scope "+scope+"\n"))
		}()
	}
	a, b := <-done, <-done
	if !((a == nil && errors.Is(b, os.ErrExist)) || (b == nil && errors.Is(a, os.ErrExist))) {
		t.Fatalf("competing grants: %v, %v", a, b)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("installed file: %v, %v", fi, err)
	}
	keys, err := LoadTrustedKeys(dir, false)
	if err != nil || len(keys) != 1 || len(keys[0].Scope) != 1 {
		t.Fatalf("installed trust: %v, %v", keys, err)
	}
	key, err := imagesig.ParsePrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	for _, name := range []string{"local-dev", "workbench", "debian"} {
		_, err := imagesig.Verify(keys, name, nil, imagesig.Sign(key, name, nil))
		want := name == "local-dev" && keys[0].Scope[0] == "local-*" || name == "workbench" && keys[0].Scope[0] == "workbench"
		if (err == nil) != want {
			t.Fatalf("%s: expected trust %t, got %v", name, want, err)
		}
	}
	// The same key can get more names. It never loses one this way, and
	// another key never takes its place.
	had := keys[0].Scope[0]
	if err := installLocalKey(dir, file, strings.NewReader(string(pub)+"scope "+had+" tools\n")); err != nil {
		t.Fatal(err)
	}
	other, _, err := imagesig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{string(pub) + "scope tools\n", string(other) + "scope " + had + " tools\n"} {
		if err := installLocalKey(dir, file, strings.NewReader(data)); !errors.Is(err, os.ErrExist) {
			t.Fatalf("narrower or other grant: %v", err)
		}
	}
	if keys, err = LoadTrustedKeys(dir, false); err != nil || len(keys) != 1 || strings.Join(keys[0].Scope, " ") != had+" tools" {
		t.Fatalf("widened trust: %v, %v", keys, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("temporary files left behind: %v, %v", entries, err)
	}
	if err := os.Symlink(file, path+".pub"); err != nil {
		t.Fatal(err)
	}
	if err := installLocalKey(dir, file+".pub", bytes.NewReader(append(pub, "scope base\n"...))); !errors.Is(err, os.ErrExist) || strings.Contains(err.Error(), ".enroll-") || !strings.Contains(err.Error(), file+".pub") {
		t.Fatalf("existing link: %v", err)
	}
}
