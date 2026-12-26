package imagebuild

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"scuro/internal/systemlist"
)

// archive is a stand-in for the Debian archives: what each URL returns.
type archive struct {
	mu    sync.Mutex
	files map[string]string
	asked []string
}

func (a *archive) fetch(url string) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.asked = append(a.asked, url)
	if body, ok := a.files[url]; ok {
		return []byte(body), nil
	}
	return nil, httpStatus(404)
}

func debPackage(name, version, body string) systemlist.Package {
	return systemlist.Package{Name: name, Version: version, Architecture: "amd64",
		Filename: "pool/main/" + name + ".deb", Size: int64(len(body)), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(body)))}
}

func TestFetchCheckedKeepsPackages(t *testing.T) {
	p := debPackage("sudo", "1:1.9", "the package")
	live, snap := "https://live.example/debian", "https://snap.example/debian/"
	a := &archive{files: map[string]string{snap + p.Filename: "the package"}}
	b := &Builder{Root: t.TempDir(), Fetch: a.fetch, Sleep: func(time.Duration) { t.Error("waited for a file that is not there") }}
	for range 2 {
		got, err := b.fetchChecked([]string{live, snap}, p)
		if err != nil || string(got) != "the package" {
			t.Fatalf("%q %v", got, err)
		}
	}
	if len(a.asked) != 2 || !strings.HasPrefix(a.asked[0], live) || !strings.HasPrefix(a.asked[1], snap) {
		t.Errorf("asked %v, want each archive once", a.asked)
	}
	// debootstrap looks for this name.
	kept := filepath.Join(b.debDir(), "sudo_1%3a1.9_amd64.deb")
	if err := os.WriteFile(kept, []byte("damaged"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := b.fetchChecked([]string{snap}, p); err != nil || string(got) != "the package" {
		t.Fatalf("a damaged file was used: %q %v", got, err)
	}
	if got, _ := os.ReadFile(kept); string(got) != "the package" {
		t.Errorf("the damaged file stays: %q", got)
	}
}

func TestFetchCheckedRefusesWrongPackage(t *testing.T) {
	p := debPackage("sudo", "1.9", "the package")
	a := &archive{files: map[string]string{"https://live.example/" + p.Filename: "another one"}}
	b := &Builder{Root: t.TempDir(), Fetch: a.fetch, Sleep: func(time.Duration) {}}
	if _, err := b.fetchChecked([]string{"https://live.example"}, p); err == nil || !strings.Contains(err.Error(), "signed index") {
		t.Fatalf("got %v", err)
	}
	if left, _ := os.ReadDir(b.debDir()); len(left) != 0 {
		t.Errorf("a wrong package was kept: %v", left)
	}
}

func TestFetchCheckedTriesAgain(t *testing.T) {
	p := debPackage("sudo", "1.9", "the package")
	tries, waits := 0, 0
	b := &Builder{Root: t.TempDir(), Sleep: func(time.Duration) { waits++ }, Fetch: func(string) ([]byte, error) {
		if tries++; tries < 3 {
			return nil, httpStatus(503)
		}
		return []byte("the package"), nil
	}}
	if _, err := b.fetchChecked([]string{"https://live.example"}, p); err != nil || waits != 2 {
		t.Fatalf("%d waits, %v", waits, err)
	}
}

func TestDownloadSystem(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, MkosiDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, MkosiDir, "mkosi.conf"), []byte("Release=trixie\nSnapshot=20261101T000000Z\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := &archive{files: map[string]string{}}
	var index strings.Builder
	add := func(name, version string) {
		p := debPackage(name, version, name+version)
		p.Filename = "pool/main/" + name + "_" + version + ".deb"
		a.files[debianArchive+"/"+p.Filename] = name + version
		fmt.Fprintf(&index, "Package: %s\nVersion: %s\nArchitecture: amd64\nFilename: %s\nSize: %d\nSHA256: %s\n\n", name, version, p.Filename, p.Size, p.SHA256)
	}
	for _, n := range []string{"base-files", "busybox-static", "debootstrap", "e2fsprogs", "unrelated"} {
		add(n, "1")
	}
	add("base-files", "2")
	b := &Builder{Root: root, Fetch: a.fetch}
	b.Run = runnerFunc(func(c Cmd) error {
		if c.Sudo {
			t.Errorf("sudo %v: a download needs none", c.Argv)
		}
		if c.Argv[0] != "debootstrap" || c.Argv[1] != "--print-debs" || c.Argv[len(c.Argv)-1] != debianSnapshot+"20261101T000000Z" {
			return errors.New("unexpected command")
		}
		lists := filepath.Join(c.Argv[len(c.Argv)-2], "var/lib/apt/lists")
		if err := os.MkdirAll(lists, 0o755); err != nil {
			return err
		}
		fmt.Fprintln(c.Stdout, "base-files")
		return os.WriteFile(filepath.Join(lists, "x_dists_trixie_main_binary-amd64_Packages"), []byte(index.String()), 0o644)
	})
	old := filepath.Join(b.debDir(), "index-trixie-20260101T000000Z")
	if err := os.MkdirAll(old, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := b.DownloadSystem(&Spec{Name: "debian", System: &SystemSpec{}}); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(b.debDir())
	var got []string
	for _, e := range ents {
		got = append(got, e.Name())
	}
	want := []string{"base-files_2_amd64.deb", "busybox-static_1_amd64.deb", "debootstrap_1_amd64.deb", "e2fsprogs_1_amd64.deb", "index-trixie-20261101T000000Z"}
	if !slices.Equal(got, want) {
		t.Errorf("kept %v, want %v", got, want)
	}

	// The live archive changes, so its index is not used again.
	live := &systemSource{release: "trixie", mirror: debianArchive, archives: []string{debianArchive}}
	stale := filepath.Join(b.debDir(), "index-trixie-live", "stale")
	if err := keepFile(stale, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := b.downloadSystem(live, &Spec{System: &SystemSpec{}}); err == nil {
		t.Error("the stand-in only lists the snapshot")
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("an old index of the live archive was kept: %v", err)
	}
	if err := b.DownloadSystem(&Spec{Name: "web"}); err == nil {
		t.Error("an image without a system was accepted")
	}
}
