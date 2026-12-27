package packaging

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A release whose kernel or image has a number that is already used would never
// reach a host that has the old one.
func TestReleaseNumbersAreNew(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("no python3")
	}
	manifest := func(release int, mark string) string {
		return fmt.Sprintf("{\n  \"release\": %d,\n  \"mark\": %q\n}\n", release, mark)
	}
	line := func(version, what string, release int, text string) string {
		return fmt.Sprintf("%s %s %d %x\n", version, what, release, sha256.Sum256([]byte(text)))
	}
	published := "# a comment\n\n" +
		line("v0.0.1", "kernel", 2, manifest(2, "old")) + line("v0.0.1", "image", 10, manifest(10, "old")) +
		// A hotfix of the older version, which came later.
		line("v0.0.0.1", "image", 9, manifest(9, "hotfix"))
	version, err := os.ReadFile("../VERSION")
	if err != nil {
		t.Fatal(err)
	}
	current := strings.TrimSpace(string(version))
	for _, tt := range []struct {
		name, kernel, image, numbers, want string
		ok                                 bool
	}{
		{"both higher", manifest(3, "new"), manifest(11, "new"), published, "image release 11: higher", true},
		{"same kernel", manifest(2, "old"), manifest(11, "new"), published, "the same kernel as in v0.0.1", true},
		{"other kernel, same number", manifest(2, "new"), manifest(11, "new"), published, "Sign it with release 3 or higher", false},
		{"image from a clean machine", manifest(3, "new"), manifest(1, "new"), published, "Sign it with release 11 or higher", false},
		{"image of the hotfix", manifest(3, "new"), manifest(9, "hotfix"), published, "Sign it with release 11 or higher", false},
		{"version is published", manifest(3, "new"), manifest(11, "new"), published + line(current, "image", 1, ""), "already published", false},
		{"damaged list", manifest(3, "new"), manifest(11, "new"), "v0.0.1 image 10\n", "line 1 is not", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, text := range map[string]string{"manifest.json": tt.kernel, "image/manifest.json": tt.image, "numbers": tt.numbers} {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if out, err := exec.Command("tar", "-C", dir, "-cf", filepath.Join(dir, "cpu.tar"), "manifest.json").CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			cmd := exec.Command("sh", checkNumbers, filepath.Join(dir, "cpu.tar"), filepath.Join(dir, "image"))
			cmd.Env = append(os.Environ(), "SCURO_RELEASE_NUMBERS="+filepath.Join(dir, "numbers"))
			out, err := cmd.CombinedOutput()
			if (err == nil) != tt.ok || !strings.Contains(string(out), tt.want) {
				t.Errorf("got %v: %s\nwant ok %v and %q", err, out, tt.ok, tt.want)
			}
		})
	}
}

// The list in the repository can be read, and the version of this checkout is not in it.
func TestPublishedReleaseNumbers(t *testing.T) {
	b, err := os.ReadFile("../tools/release/published.txt")
	if err != nil {
		t.Fatal(err)
	}
	version, err := os.ReadFile("../VERSION")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for l := range strings.Lines(string(b)) {
		f := strings.Fields(l)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if len(f) != 4 || (f[1] != "kernel" && f[1] != "image") || len(f[3]) != 64 {
			t.Errorf("unreadable line: %q", l)
			continue
		}
		if f[0] == strings.TrimSpace(string(version)) || seen[f[0]+f[1]] {
			t.Errorf("%s %s: published twice, or the version of this checkout", f[0], f[1])
		}
		seen[f[0]+f[1]] = true
	}
	if !seen["v0.1.0-alpha.1kernel"] || !seen["v0.1.0-alpha.1image"] {
		t.Error("v0.1.0-alpha.1 is missing")
	}
}
