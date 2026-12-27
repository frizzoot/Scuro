package imagebuild

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const debianTree = "../../images/debian/tree"

func checkModes(t *testing.T, tree string, want map[string]fs.FileMode) {
	t.Helper()
	for name, mode := range want {
		st, err := os.Lstat(filepath.Join(tree, name))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != mode {
			t.Errorf("%q: mode %o, want %o", name, st.Mode().Perm(), mode)
		}
	}
}

// The files of the Debian tree that each user of the machine needs keep working after a
// checkout and a build with a private umask. What an image author made private stays
// private, also beside these files.
func TestPublicTreeModes(t *testing.T) {
	for _, umask := range []string{"022", "077"} {
		t.Run(umask, func(t *testing.T) {
			src, tree := filepath.Join(t.TempDir(), "src"), filepath.Join(t.TempDir(), "tree")
			// The first copy is without -p, as git makes the files of a checkout.
			script := `set -e
umask ` + umask + `
cp -R ` + debianTree + ` "$1"
cd "$1"
for d in usr/libexec/acme usr/bin/acme usr/sbin/acme etc/profile.d/acme etc/ssh/ssh_config.d/acme etc/own; do
	mkdir -p $d
	echo x > $d/local-data
	echo x > $d/tool
	chmod 600 $d/local-data
	chmod 700 $d/tool $d
done
echo x > usr/sbin/local-tool
chmod 750 usr/sbin/local-tool
echo x > etc/ssh/ssh_config.d/60-own.conf
chmod 600 etc/ssh/ssh_config.d/60-own.conf
cp -R -p "$1" "$2"`
			if out, err := exec.Command("sh", "-c", script, "sh", src, tree).CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			if err := publicTreeModes(tree); err != nil {
				t.Fatal(err)
			}
			want := map[string]fs.FileMode{
				"": 0o755, "etc": 0o755, "etc/ssh": 0o755, "etc/ssh/ssh_config.d": 0o755, "etc/profile.d": 0o755,
				"usr": 0o755, "usr/libexec": 0o755, "usr/sbin": 0o755,
				"etc/ssh/ssh_config.d/50-scuro.conf": 0o644,
				"etc/profile.d/scuro.sh":             0o644,
				"usr/libexec/scuro-ssh-proxy":        0o755,
				"usr/sbin/reboot":                    0o755,
				"usr/sbin/local-tool":                0o750,
				"etc/ssh/ssh_config.d/60-own.conf":   0o600,
			}
			for _, d := range []string{"usr/libexec/acme", "usr/bin/acme", "usr/sbin/acme", "etc/profile.d/acme", "etc/ssh/ssh_config.d/acme", "etc/own"} {
				want[d], want[d+"/local-data"], want[d+"/tool"] = 0o700, 0o600, 0o700
			}
			checkModes(t, tree, want)
		})
	}
}

// A tree without Scuro's files keeps all its modes, and a link is not followed.
func TestPublicTreeModesOtherImage(t *testing.T) {
	tree, outside := t.TempDir(), t.TempDir()
	script := `set -e
umask 077
mkdir -p "$1/usr/libexec/acme" "$1/etc/ssh" "$2/profile.d"
echo x > "$1/usr/libexec/acme/local-data"
echo x > "$2/profile.d/scuro.sh"
echo x > "$2/reboot"
ln -s "$2/profile.d" "$1/etc/profile.d"
mkdir "$1/usr/sbin"
ln -s "$2/reboot" "$1/usr/sbin/reboot"
chmod 700 "$1" "$2"`
	if out, err := exec.Command("sh", "-c", script, "sh", tree, outside).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if err := publicTreeModes(tree); err != nil {
		t.Fatal(err)
	}
	checkModes(t, tree, map[string]fs.FileMode{"": 0o700, "usr": 0o700, "usr/libexec": 0o700, "usr/libexec/acme": 0o700,
		"usr/libexec/acme/local-data": 0o600, "etc": 0o700, "usr/sbin": 0o700})
	checkModes(t, outside, map[string]fs.FileMode{"": 0o700, "profile.d": 0o700, "profile.d/scuro.sh": 0o600, "reboot": 0o600})
}

// A new file of the Debian tree must be in the list, or here because no program of a user
// needs it.
func TestPublicTreeFilesMatchDebian(t *testing.T) {
	seen := map[string]bool{}
	err := filepath.WalkDir(debianTree, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		name, err := filepath.Rel(debianTree, p)
		if err != nil {
			return err
		}
		name = filepath.ToSlash(name)
		seen[name] = true
		mode, public := publicTreeFiles[name]
		if rootOnly := strings.HasPrefix(name, "etc/apt/") || strings.HasPrefix(name, "etc/ssh/sshd_config.d/"); public == rootOnly {
			t.Errorf("%s: public %v, only for root %v", name, public, rootOnly)
		}
		st, err := d.Info()
		if err != nil {
			return err
		}
		if public && (st.Mode()&0o100 != 0) != (mode&0o100 != 0) {
			t.Errorf("%s: mode %o in the tree, %o in the list", name, st.Mode().Perm(), mode)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for name := range publicTreeFiles {
		if !seen[name] {
			t.Errorf("%s is not in the Debian tree", name)
		}
	}
}
