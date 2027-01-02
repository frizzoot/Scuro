package limits

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "limits.json")
	if l, err := Load(path, false); err != nil || l != (Limits{}) {
		t.Fatalf("no file: %+v, %v", l, err)
	}
	want := Limits{VCPUs: 8, MemoryMiB: 16384}
	if err := os.WriteFile(path, want.JSON(), 0o644); err != nil {
		t.Fatal(err)
	}
	if l, err := Load(path, false); err != nil || l != want {
		t.Fatalf("%+v, %v", l, err)
	}
	for _, bad := range []string{"", "{", `{"vcpus":-1,"memory_mib":0}`, `{"vcpus":1,"memory_mib":1,"cpus":2}`, `{"vcpus":2000000,"memory_mib":0}`,
		"null", "[]", "8", "{}", `{"vcpus":null,"memory_mib":0}`, `{"vcpus":4,"vcpus":0,"memory_mib":0}`, `{"vcpus":4}`, `{"memory_mib":4}`,
		`{"VCPUS":4,"memory_mib":0}`, `{"vcpus":"4","memory_mib":0}`, `{"vcpus":4.5,"memory_mib":0}`, `{"vcpus":[4],"memory_mib":0}`, `{"vcpus":{},"memory_mib":0}`,
		`{"vcpus":4,"memory_mib":0}}`, `{"vcpus":4,"memory_mib":0} {}`, `{"vcpus":4,"memory_mib":0`,
		"{}" + strings.Repeat(" ", 4094) + "x", `{"vcpus":4,"memory_mib":0}` + strings.Repeat(" ", 4096),
	} {
		if err := os.WriteFile(path, []byte(bad), 0o644); err != nil {
			t.Fatal(err)
		}
		if l, err := Load(path, false); err == nil || l != (Limits{}) {
			t.Errorf("%q: %+v, %v", bad, l, err)
		}
	}
}

// A link to nowhere is not a host without limits.
func TestLoadRefusesABrokenLink(t *testing.T) {
	path := filepath.Join(t.TempDir(), "limits.json")
	if err := os.Symlink("gone", path); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, false); err == nil {
		t.Fatal("accepted")
	}
}

func TestLoadNeedsATrustedFolder(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(filepath.Join(dir, "limits.json"), true); err == nil {
		t.Fatal("a directory that anyone can write was accepted")
	}
}

func TestProblems(t *testing.T) {
	l := Limits{VCPUs: 8, MemoryMiB: 8192}
	if p := l.Problems("web", Limits{6, 4096}, Limits{2, 4096}); len(p) != 0 {
		t.Fatalf("an exact fit was refused: %v", p)
	}
	p := l.Problems("web", Limits{6, 4096}, Limits{3, 4097})
	if len(p) != 2 || !strings.Contains(p[0], "needs 3 vCPUs, and this host allows 8") || !strings.Contains(p[1], "allows 8.0 GiB") {
		t.Fatalf("%q", p)
	}
	if p := (Limits{}).Problems("web", Limits{900, 1 << 20}, Limits{64, 1 << 20}); len(p) != 0 {
		t.Fatalf("no limit: %v", p)
	}
}
