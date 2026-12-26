package packageinventory

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const a = "Package: curl\nStatus: install ok installed\nVersion: 1:8.12.1-2+deb13u1\nArchitecture: amd64\nSource: curl (1:8.12.1-2)\nOrigin: Debian\nDescription: ignored\n continuation\n"
const b = "Package: libc6\nStatus: hold ok installed\nVersion: 2.42-1\nArchitecture: amd64\n"

func TestResolvedContentsDeterministic(t *testing.T) {
	first, err := FromDPKG(strings.NewReader(a + "\n" + b))
	if err != nil {
		t.Fatal(err)
	}
	second, err := FromDPKG(strings.NewReader(b + "\n" + a + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	x, err := Encode(first)
	if err != nil {
		t.Fatal(err)
	}
	y, err := Encode(second)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(x, y) {
		t.Fatalf("order changed inventory: %s != %s", x, y)
	}
	p := first.Packages[0]
	if p.Version != "1:8.12.1-2+deb13u1" || p.SourceVersion != "1:8.12.1-2" || p.Origin != "Debian" {
		t.Fatalf("lost resolved identity: %+v", p)
	}
	if first.Packages[1].Origin != "unknown" || first.Unmanaged != "unknown" {
		t.Fatal("guessed unknown coverage")
	}
	if _, err := Decode(x); err != nil {
		t.Fatal(err)
	}
}

func TestRejectIncompleteAmbiguousOrMalformedMetadata(t *testing.T) {
	for _, data := range []string{"", a + "\n" + a, strings.ReplaceAll(a, "install ok installed", "install ok unpacked"),
		strings.ReplaceAll(a, "Architecture: amd64", "Architecture: amd64\nArchitecture: all"),
		strings.ReplaceAll(a, "Package: curl", "Package: ../curl"), strings.ReplaceAll(a, "Version: 1:8.12.1-2+deb13u1", "Version: $(false)"),
		" continuation\n" + a, strings.ReplaceAll(a, "Origin: Debian", "Origin: Debian\x1b"),
		strings.ReplaceAll(a, "Source: curl (1:8.12.1-2)", "Source: curl broken")} {
		if _, err := FromDPKG(strings.NewReader(data)); err == nil {
			t.Errorf("accepted bad metadata %q", data)
		}
	}
	inv, _ := FromDPKG(strings.NewReader(a))
	raw, _ := Encode(inv)
	for _, data := range [][]byte{append(bytes.Clone(raw), []byte("{}")...), bytes.Replace(raw, []byte(`"schema_version": 1`), []byte(`"schema_version": 1, "schema_version": 1`), 1),
		bytes.Replace(raw, []byte(`"schema_version": 1`), []byte(`"schema_version": 2`), 1), bytes.Replace(raw, []byte(`"schema_version": 1`), []byte(`"extra": 1, "schema_version": 1`), 1)} {
		if _, err := Decode(data); err == nil {
			t.Error("accepted noncanonical or unknown schema")
		}
	}
}

func TestRemovedAndMultiarchRecords(t *testing.T) {
	inv, err := FromDPKG(strings.NewReader(b + "\nPackage: old\nStatus: deinstall ok config-files\n\n" + strings.ReplaceAll(b, "amd64", "i386")))
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Packages) != 2 || inv.Packages[1].Architecture != "i386" {
		t.Fatalf("wrong installed records: %+v", inv.Packages)
	}
}

func tree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for path, data := range map[string]string{"var/lib/dpkg/status": a + "\n" + b, "var/lib/apt/lists/index": "metadata", "var/cache/apt/archive": "cache",
		"usr/lib/os-release": "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n"} {
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestCaptureEmbedsBeforeRemovingOnlyMetadata(t *testing.T) {
	root := tree(t)
	keep := filepath.Join(root, "var/lib/preserved")
	os.WriteFile(keep, []byte("keep"), 0600)
	data, err := Capture(root)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	if inv.Distribution != "debian" || inv.Release != "13" || inv.Codename != "trixie" {
		t.Fatal(inv)
	}
	embedded, err := os.ReadFile(filepath.Join(root, Path))
	if err != nil || !bytes.Equal(data, embedded) {
		t.Fatal("inventory not embedded")
	}
	st, _ := os.Stat(filepath.Join(root, Path))
	if st.Mode().Perm() != 0644 {
		t.Fatal(st.Mode())
	}
	for _, name := range []string{"var/lib/dpkg", "var/lib/apt/lists", "var/cache/apt"} {
		if _, err := os.Stat(filepath.Join(root, name)); !os.IsNotExist(err) {
			t.Fatalf("metadata remains: %s", name)
		}
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("unrelated files removed")
	}
}

func TestFailurePreservesMetadataAndRefusesSymlinkEscape(t *testing.T) {
	for _, escape := range []bool{false, true} {
		root := tree(t)
		if escape {
			outside := t.TempDir()
			os.WriteFile(filepath.Join(outside, "sentinel"), []byte("keep"), 0600)
			os.Symlink(outside, filepath.Join(root, "usr/lib/scuro"))
			if _, err := Capture(root); err == nil {
				t.Fatal("escaped root")
			}
			if data, _ := os.ReadFile(filepath.Join(outside, "sentinel")); string(data) != "keep" {
				t.Fatal("outside data changed")
			}
			if _, err := os.Stat(filepath.Join(outside, "inventory.json")); !os.IsNotExist(err) {
				t.Fatal("outside inventory created")
			}
		} else {
			os.WriteFile(filepath.Join(root, "var/lib/dpkg/status"), []byte("malformed"), 0644)
			if _, err := Capture(root); err == nil {
				t.Fatal("accepted bad database")
			}
		}
		if _, err := os.Stat(filepath.Join(root, "var/lib/dpkg/status")); err != nil {
			t.Fatal("metadata removed after failure")
		}
	}
	if _, err := Capture("/"); err == nil {
		t.Fatal("accepted host root")
	}
	alias := filepath.Join(t.TempDir(), "root-alias")
	os.Symlink("/", alias)
	if _, err := Capture(alias); err == nil {
		t.Fatal("accepted symlink to host root")
	}
}

func TestInventoryOutputDoesNotTruncateHardlinks(t *testing.T) {
	root := tree(t)
	outside := filepath.Join(t.TempDir(), "original")
	os.WriteFile(outside, []byte("keep"), 0600)
	os.MkdirAll(filepath.Dir(filepath.Join(root, Path)), 0755)
	if err := os.Link(outside, filepath.Join(root, Path)); err != nil {
		t.Fatal(err)
	}
	if _, err := Capture(root); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(outside); string(data) != "keep" {
		t.Fatal("hardlink target changed")
	}
}
