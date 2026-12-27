package imagebuild

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The files of the Debian tree that each user of the machine needs keep working after a
// checkout and a build with a private umask. Private files of a tree stay private.
func TestPublicTreeModes(t *testing.T) {
	for _, umask := range []string{"022", "077"} {
		src, tree := filepath.Join(t.TempDir(), "src"), filepath.Join(t.TempDir(), "tree")
		// Without -p, as git makes the files of a checkout.
		script := `umask ` + umask + ` && cp -R ../../images/debian/tree "$1" && mkdir -p "$1/etc/own" && echo x > "$1/etc/own/key" && chmod 600 "$1/etc/own/key" && cp -R -p "$1" "$2"`
		if out, err := exec.Command("sh", "-c", script, "sh", src, tree).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		if err := publicTreeModes(tree); err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string]fs.FileMode{
			"": 0o755, "etc": 0o755, "etc/ssh": 0o755, "etc/ssh/ssh_config.d": 0o755, "usr": 0o755, "usr/libexec": 0o755,
			"etc/ssh/ssh_config.d/50-scuro.conf": 0o644,
			"etc/profile.d/scuro.sh":             0o644,
			"usr/libexec/scuro-ssh-proxy":        0o755,
			"usr/sbin/reboot":                    0o755,
			"etc/own/key":                        0o600,
		} {
			st, err := os.Lstat(filepath.Join(tree, name))
			if err != nil {
				t.Fatal(err)
			}
			if st.Mode().Perm() != want {
				t.Errorf("umask %s, %q: mode %o, want %o", umask, name, st.Mode().Perm(), want)
			}
		}
	}
	if err := publicTreeModes(t.TempDir()); err != nil {
		t.Errorf("a tree without these folders: %v", err)
	}
}
