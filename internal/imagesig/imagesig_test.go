package imagesig

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func pair(t *testing.T) (PublicKey, []byte) {
	t.Helper()
	pubF, privF, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParsePublic(pubF)
	if err != nil {
		t.Fatal(err)
	}
	return pub, privF
}

func TestSignVerify(t *testing.T) {
	pub, privF := pair(t)
	priv, err := ParsePrivate(privF)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := pair(t)
	manifest := []byte(`{"version":2}`)
	sig := Sign(priv, "base", manifest)

	if id, err := Verify([]PublicKey{other, pub}, "base", manifest, sig); err != nil || id != pub.ID {
		t.Fatalf("valid signature rejected: %v %s", err, id)
	}
	for name, c := range map[string]struct {
		keys     []PublicKey
		name     string
		manifest []byte
		sig      []byte
	}{
		"no keys":        {nil, "base", manifest, sig},
		"wrong key":      {[]PublicKey{other}, "base", manifest, sig},
		"other name":     {[]PublicKey{pub}, "gpu", manifest, sig},
		"edited":         {[]PublicKey{pub}, "base", []byte(`{"version":3}`), sig},
		"garbage sig":    {[]PublicKey{pub}, "base", manifest, []byte("hello")},
		"truncated sig":  {[]PublicKey{pub}, "base", manifest, sig[:len(sig)-10]},
		"wrong key id":   {[]PublicKey{pub}, "base", manifest, []byte(strings.Replace(string(sig), pub.ID, other.ID, 1))},
		"extra manifest": {[]PublicKey{pub}, "base", append(manifest, ' '), sig},
	} {
		if _, err := Verify(c.keys, c.name, c.manifest, c.sig); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseRejects(t *testing.T) {
	pubF, privF, _ := Generate()
	if _, err := ParsePublic(privF); err == nil {
		t.Error("private key parsed as public")
	}
	if _, err := ParsePrivate(pubF); err == nil {
		t.Error("public key parsed as private")
	}
	if _, err := ParsePublic([]byte("scuro-image-pubkey-v1 AAAA\n")); err == nil {
		t.Error("short key accepted")
	}
}

func TestLoadDir(t *testing.T) {
	dir := t.TempDir()
	pubF, _, _ := Generate()
	os.WriteFile(filepath.Join(dir, "alex.pub"), pubF, 0o644)
	os.WriteFile(filepath.Join(dir, "README"), []byte("ignored"), 0o644)
	keys, err := LoadDir(dir, nil)
	if err != nil || len(keys) != 1 {
		t.Fatalf("got %v %v", keys, err)
	}
	os.WriteFile(filepath.Join(dir, "bad.pub"), []byte("nope"), 0o644)
	if _, err := LoadDir(dir, nil); err == nil {
		t.Error("bad key file accepted")
	}
}

func TestLoadDirReadsOnlyKeyFiles(t *testing.T) {
	pub, _, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	// The name of the directory is a name, not a pattern.
	dir := filepath.Join(t.TempDir(), "keys[1]")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "a.pub"), pub, 0o644)
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o644)
	if keys, err := LoadDir(dir, nil); err != nil || len(keys) != 1 {
		t.Fatalf("%d keys, %v", len(keys), err)
	}
	if keys, err := LoadDir(filepath.Join(dir, "missing"), nil); err != nil || len(keys) != 0 {
		t.Fatalf("a directory that is not there: %d keys, %v", len(keys), err)
	}
	for name, put := range map[string]func(path string) error{
		"a pipe":      func(p string) error { return syscall.Mkfifo(p, 0o644) },
		"a huge file": func(p string) error { return os.WriteFile(p, append(pub, make([]byte, maxKeyFile)...), 0o644) },
		"a directory": func(p string) error { return os.Mkdir(p, 0o755) },
	} {
		p := filepath.Join(dir, "b.pub")
		if err := put(p); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadDir(dir, nil); err == nil {
			t.Errorf("read %s as a key", name)
		}
		os.Remove(p)
	}
}

func TestVolumeDomainIsSeparate(t *testing.T) {
	pubF, privF, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := ParsePublic(pubF)
	priv, _ := ParsePrivate(privF)
	keys := []PublicKey{pub}
	m := []byte("manifest")
	if _, err := VerifyVolume(keys, "x", m, SignVolume(priv, "x", m)); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(keys, "x", m, SignVolume(priv, "x", m)); err == nil {
		t.Error("volume signature accepted for an image")
	}
	if _, err := VerifyVolume(keys, "x", m, Sign(priv, "x", m)); err == nil {
		t.Error("image signature accepted for a volume")
	}
	if _, err := VerifyVolume(keys, "y", m, SignVolume(priv, "x", m)); err == nil {
		t.Error("signature for another volume accepted")
	}
}

func TestScope(t *testing.T) {
	pubF, privF, _ := Generate()
	priv, _ := ParsePrivate(privF)
	scoped := append([]byte(nil), pubF...)
	scoped = append(scoped, []byte("# acme's images only\nscope acme-* tools\n\nscope extra\n")...)
	pub, err := ParsePublic(scoped)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(pub.Scope, " ") != "acme-* tools extra" {
		t.Fatalf("scope %v", pub.Scope)
	}
	for name, want := range map[string]bool{"acme-base": true, "acme-": true, "tools": true, "extra": true, "tools2": false, "base": false, "acme": false, "pi-box": false} {
		if pub.Allows(name) != want {
			t.Errorf("Allows(%q) = %v", name, !want)
		}
	}
	// No scope means any name.
	plain, _ := ParsePublic(pubF)
	if !plain.Allows("anything") {
		t.Error("an unscoped key should allow any name")
	}
	manifest := []byte(`{}`)
	if _, err := Verify([]PublicKey{pub}, "acme-base", manifest, Sign(priv, "acme-base", manifest)); err != nil {
		t.Errorf("in scope: %v", err)
	}
	_, err = Verify([]PublicKey{pub}, "base", manifest, Sign(priv, "base", manifest))
	if err == nil || !strings.Contains(err.Error(), "trusted only for") {
		t.Errorf("out of scope: %v", err)
	}
	if _, err := VerifyVolume([]PublicKey{pub}, "base", manifest, SignVolume(priv, "base", manifest)); err == nil {
		t.Error("volume outside scope accepted")
	}
	// The same key trusted without a scope as well (two files): allowed.
	if _, err := Verify([]PublicKey{pub, plain}, "base", manifest, Sign(priv, "base", manifest)); err != nil {
		t.Errorf("unscoped duplicate should allow: %v", err)
	}
}

func TestScopeParseRejects(t *testing.T) {
	pubF, _, _ := Generate()
	for name, extra := range map[string]string{
		"unknown line":   "trust everything\n",
		"empty scope":    "scope\n",
		"bare star":      "scope *\n",
		"star in middle": "scope a*b\n",
		"upper case":     "scope Acme-*\n",
		"slash":          "scope ../x\n",
		"long":           "scope " + strings.Repeat("a", 65) + "\n",
	} {
		if _, err := ParsePublic(append(append([]byte(nil), pubF...), extra...)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Directory loading fails closed on a bad file.
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "bad.pub"), append(append([]byte(nil), pubF...), "scope *\n"...), 0o644)
	if _, err := LoadDir(dir, nil); err == nil {
		t.Error("a bad key file should fail the whole load")
	}
}

func TestHybridSignatureRequiresBothHalves(t *testing.T) {
	pub, raw := pair(t)
	key, err := ParsePrivate(raw)
	clear(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	manifest := []byte("reviewed manifest")
	sig := Sign(key, "base", manifest)
	if string(sig) != string(Sign(key, "base", manifest)) {
		t.Fatal("artifact signature is not reproducible")
	}
	for _, i := range []int{2, 3} {
		fields := strings.Fields(string(sig))
		fields[i] = strings.Repeat("A", len(fields[i]))
		if _, err := Verify([]PublicKey{pub}, "base", manifest, []byte(strings.Join(fields, " "))); err == nil {
			t.Fatalf("signature verified without valid half %d", i)
		}
	}
	if _, err := VerifyRelease(pub, manifest, sig); err == nil {
		t.Fatal("image signature verified as a release signature")
	}
}

func TestVolumeOnlyPublisher(t *testing.T) {
	pubF, privF, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParsePublic(append(pubF, []byte("scope nvidia-*\nusage volume\n")...))
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ParsePrivate(privF)
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Destroy()
	const name = "nvidia-driver"
	manifest := []byte("manifest")
	keys := []PublicKey{pub}
	if _, err := VerifyVolume(keys, name, manifest, SignVolume(priv, name, manifest)); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(keys, name, manifest, Sign(priv, name, manifest)); err == nil {
		t.Fatal("a volume-only key authorized a VM image")
	}
	if _, err := VerifyVolume(keys, "other", manifest, SignVolume(priv, "other", manifest)); err == nil {
		t.Fatal("key authorized a volume outside its scope")
	}
}
