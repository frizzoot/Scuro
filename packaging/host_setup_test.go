package packaging

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// fakeSudo stands in for sudo, which the scripts run each privileged command
// with. It works below a directory instead of in /etc and notes each command. The
// command with the number SCURO_TEST_STOP and those after it do not run, as in
// a power failure. The write with the number SCURO_TEST_FULL fills the disk.
const fakeSudo = `#!/bin/sh
n=1
if [ -e "$SCURO_TEST_ROOT/commands" ]; then
  while read -r _; do n=$((n + 1)); done < "$SCURO_TEST_ROOT/commands"
fi
[ -z "${SCURO_TEST_STOP:-}" ] || [ "$n" -lt "$SCURO_TEST_STOP" ] || exit 1
for a do
  shift
  case "$a" in /etc|/etc/*|/var/lib/scuro/*) a=$SCURO_TEST_ROOT$a ;; esac
  set -- "$@" "$a"
done
code=0
if [ "$n" = "${SCURO_TEST_FULL:-}" ]; then
  echo 'a part of' > "$2"
  code=1
elif [ "$1" != apparmor_parser ]; then
  "$@" || code=$?
fi
echo "$code $*" >> "$SCURO_TEST_ROOT/commands"
exit "$code"
`

// readCommands returns the commands of the last setup below root, each after its
// exit code.
func readCommands(t *testing.T, root string) [][]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "commands"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	var out [][]string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if l != "" {
			out = append(out, strings.Fields(l))
		}
	}
	return out
}

// notOnDisk follows the commands and returns what they left open: the files
// whose content a power failure can empty, and the files and directories whose name
// it can lose.
func notOnDisk(commands [][]string) (data, names map[string]bool) {
	data, names = map[string]bool{}, map[string]bool{}
	move := func(set map[string]bool, from, to string) {
		for p := range set {
			if p == from || strings.HasPrefix(p, from+"/") {
				delete(set, p)
				if to != "" {
					set[to+strings.TrimPrefix(p, from)] = true
				}
			}
		}
	}
	for _, c := range commands {
		if c[0] != "0" {
			continue
		}
		last := c[len(c)-1]
		switch c[1] {
		case "tee":
			data[last], names[last] = true, true
		case "install":
			names[last] = true
			if c[2] != "-d" {
				data[last] = true
			}
		case "mv":
			move(data, c[len(c)-2], last)
			move(names, c[len(c)-2], last)
			names[last] = true
		case "rm":
			move(data, last, "")
			move(names, last, "")
		case "sync":
			delete(data, last)
			for p := range names {
				if filepath.Dir(p) == last {
					delete(names, p)
				}
			}
		}
	}
	return data, names
}

// powerCut empties each file whose content was not on the disk yet.
func powerCut(t *testing.T, root string) {
	t.Helper()
	data, _ := notOnDisk(readCommands(t, root))
	for p := range data {
		if err := os.Truncate(p, 0); err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
	}
}

const (
	kernelKey = "keys/kernel-publisher.pub"
	imageKey  = "keys/image-publisher.pub"
	keyFile   = "/etc/scuro/kernel-keys/scuro-release.pub"
)

// hostSetup runs script with the functions of host-setup.sh below root.
func hostSetup(t *testing.T, root, script string, env ...string) (string, error) {
	t.Helper()
	if err := os.Remove(root + "/commands"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	sudo, cli := filepath.Join(root, "sudo"), filepath.Join(root, "scuro")
	// No process starts while the two programs are open for writing. It would
	// inherit the open file, and Linux then refuses to run the program with
	// "Text file busy". These tests run in parallel, so this did happen.
	func() {
		syscall.ForkLock.RLock()
		defer syscall.ForkLock.RUnlock()
		writeTestFile(t, sudo, fakeSudo)
		// setup_firewall gets the rules from the scuro command.
		writeTestFile(t, cli, `#!/bin/sh
printf '%s\n' "$*" > "$SCURO_TEST_ROOT/firewall-args"
while [ "$1" != -settings-out ]; do shift; done
echo '{"new": "settings"}' > "$2"
echo 'new rules'
`)
	}()
	for _, p := range []string{sudo, cli} {
		if err := os.Chmod(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"etc/systemd/system", "tmp"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("sh", "-c", ". ./host-setup.sh\nCLI=$SCURO_TEST_ROOT/scuro\nTMP=$SCURO_TEST_ROOT/tmp\n"+script)
	cmd.Env = append(os.Environ(), append(env, "SCURO_TEST_ROOT="+root, "SU="+sudo)...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func writeTestFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const swtpmProfile = "/etc/apparmor.d/usr.bin.swtpm"

// setupSteps are the functions that write into /etc, with the files each one
// leaves behind and what these held before.
var setupSteps = []struct {
	name, script string
	before       map[string]string
}{
	{"units", `setup_unit_settings 990 36 /usr/bin/qemu /usr/sbin/nft`, map[string]string{
		"/etc/scuro/helper.env":                                 "old flags\n",
		"/etc/systemd/system/scuro-firewall.service.d/nft.conf": "old command\n",
	}},
	{"keys", `setup_release_keys ` + kernelKey + ` ` + imageKey + ` >/dev/null`, map[string]string{
		keyFile: "",
		"/etc/scuro/image-keys/scuro-release.pub": "",
	}},
	{"firewall", `setup_firewall "$CLI" 990 0 /usr/sbin/nft 0 "$TMP"`, map[string]string{
		"/etc/scuro/firewall.nft":  "old rules\n",
		"/etc/scuro/firewall.json": "old settings\n",
	}},
	{"policy", `setup_debian_policy ../images/debian/policy.json >/dev/null`, map[string]string{
		"/etc/scuro/policies/debian.json": "",
	}},
	{"apparmor", `setup_swtpm_apparmor apparmor/swtpm-scuro || [ $? -eq 2 ]`, map[string]string{
		"/etc/apparmor.d/local/usr.bin.swtpm": "# rule of the host\n# BEGIN scuro\nold\n# END scuro\n",
	}},
	{"owner", `setup_owner package`, map[string]string{
		"/etc/scuro/installer": "source\n",
	}},
}

// A power failure or a full disk during an install leaves each file as it was or
// complete, never empty, and the next install finishes the work.
func TestHostSetupSurvivesPowerCut(t *testing.T) {
	for _, step := range setupSteps {
		for _, fresh := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/fresh=%v", step.name, fresh), func(t *testing.T) {
				t.Parallel()
				host := func() string {
					root := t.TempDir()
					writeTestFile(t, root+swtpmProfile, "include if exists <local/usr.bin.swtpm>\n")
					for p, text := range step.before {
						if !fresh && text != "" {
							writeTestFile(t, root+p, text)
						}
					}
					return root
				}
				root := host()
				if out, err := hostSetup(t, root, step.script); err != nil {
					t.Fatalf("%v: %s", err, out)
				}
				commands := readCommands(t, root)
				if data, names := notOnDisk(commands); len(data) != 0 || len(names) != 0 {
					t.Errorf("not on the disk at the end: content of %v, names of %v", data, names)
				}
				after := map[string]string{}
				for p, old := range step.before {
					after[p] = readTestFile(t, root+p)
					if after[p] == "" || after[p] == old {
						t.Errorf("%s has %q after the install", p, after[p])
					}
					if st, err := os.Stat(root + p); err != nil || st.Mode().Perm() != 0o644 {
						t.Errorf("%s: %v, %v", p, st.Mode(), err)
					}
				}
				check := func(what, root string) {
					t.Helper()
					for p, old := range step.before {
						b, err := os.ReadFile(root + p)
						missing := errors.Is(err, fs.ErrNotExist) && (fresh || old == "")
						if !missing && string(b) != after[p] && (fresh || old == "" || string(b) != old) {
							t.Errorf("%s: %s has %q (%v)", what, p, b, err)
						}
					}
				}
				for i, c := range commands {
					n := i + 1
					what := fmt.Sprintf("power failure at command %d", n)
					root := host()
					if out, err := hostSetup(t, root, step.script, "SCURO_TEST_STOP="+strconv.Itoa(n)); err == nil && step.name != "apparmor" {
						// (A host whose swtpm profile cannot be read has none to change.)
						t.Errorf("%s: the install goes on: %s", what, out)
					}
					powerCut(t, root)
					check(what, root)
					if out, err := hostSetup(t, root, step.script); err != nil || out != "" {
						t.Errorf("%s: the next install says %v: %s", what, err, out)
					}
					for p := range step.before {
						if got := readTestFile(t, root+p); got != after[p] {
							t.Errorf("%s: %s has %q after the next install", what, p, got)
						}
					}

					if c[1] != "tee" {
						continue
					}
					what = fmt.Sprintf("full disk at command %d", n)
					root = host()
					out, err := hostSetup(t, root, step.script, "SCURO_TEST_FULL="+strconv.Itoa(n))
					check(what, root)
					if left := newFiles(t, root); err == nil || len(left) != 0 {
						t.Errorf("%s: %v, left %v: %s", what, err, left, out)
					}
				}
			})
		}
	}
}

var unfinished = regexp.MustCompile(`\.[A-Za-z0-9]{6}$`) // the names of mktemp

// newFiles are the unfinished files and directories below root/etc.
func newFiles(t *testing.T, root string) []string {
	t.Helper()
	var found []string
	err := filepath.WalkDir(root+"/etc", func(p string, _ fs.DirEntry, err error) error {
		if err == nil && unfinished.MatchString(p) {
			found = append(found, p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// Installers that run at the same time leave one complete file, and nothing
// that belongs to another one.
func TestWriteFileTogether(t *testing.T) {
	root := t.TempDir()
	const file = "/etc/scuro/installer"
	other := root + file + ".Other1"
	writeTestFile(t, other, "")
	out, err := hostSetup(t, root, `
pids=
for i in 1 2 3 4 5 6 7 8; do
  (head -c 200000 /dev/zero | tr '\0' "$i" | write_file `+file+`) &
  pids="$pids $!"
done
for p in $pids; do wait "$p" || exit 1; done`)
	if err != nil || out != "" {
		t.Fatalf("%v: %s", err, out)
	}
	if got := readTestFile(t, root+file); len(got) != 200000 || strings.Trim(got, got[:1]) != "" {
		t.Errorf("%d bytes, not from one writer", len(got))
	}
	if left := newFiles(t, root); !slices.Equal(left, []string{other}) {
		t.Errorf("left %v", left)
	}
}

// The printed commands work for a directory with any name.
func TestQuoted(t *testing.T) {
	for _, text := range []string{"/usr/share/scuro/keys/a-1.pub", "/home/me/My Files/a.pub", "it's; $(touch x) `x` \"\\", "", "~/a", "*"} {
		out, err := exec.Command("sh", "-c", `. ./host-setup.sh; quoted "$1"`, "sh", text).Output()
		if err != nil {
			t.Fatal(err)
		}
		if got, err := exec.Command("sh", "-c", "printf %s "+string(out)).Output(); err != nil || string(got) != text {
			t.Errorf("%q becomes %s, which is %q (%v)", text, out, got, err)
		}
	}
}

// An empty key or a directory that is gone can be a damaged install, or
// root took the trust away on purpose. The installer writes the key again only
// when the first install did not finish, and asks in all other cases.
func TestReleaseKeyRepair(t *testing.T) {
	good := readTestFile(t, kernelKey)
	other := "scuro-image-pubkey-v2 another key\n"
	const none = "none"
	for name, c := range map[string]struct {
		key, installer string // none: the file is missing
		folder         bool   // the key directory exists without the key
		used           bool   // the host has a selected kernel
		want           string // the key file after the install
		says           string
		refuses        bool
	}{
		"first install":               {key: none, installer: none, want: good},
		"no directory, finished":      {key: none, installer: "package\n", used: true, want: none, says: "/etc/scuro/kernel-keys is missing, so no kernel can start", refuses: true},
		"no directory, no kernel yet": {key: none, installer: "source\n", want: good}, // the source installer writes its record first
		"no directory, no installer":  {key: none, installer: none, used: true, want: good},
		"valid":                       {key: good, installer: "package\n", want: good},
		"another valid key":           {key: other, installer: none, want: other},
		"removed":                     {key: none, folder: true, installer: "package\n", want: none},
		"removed, unfinished":         {key: none, folder: true, installer: none, want: none},
		"empty, no installer":         {key: "", installer: none, want: good, says: "The first install did not finish"},
		"empty, empty installer":      {key: "", installer: "", want: good, says: "The first install did not finish"},
		"empty, finished":             {key: "", installer: "package\n", want: "", says: "is empty or damaged", refuses: true},
		"damaged, finished":           {key: "\x00\x00\x00", installer: "source\n", want: "\x00\x00\x00", says: "is empty or damaged", refuses: true},
		"damaged, unfinished":         {key: "\x00\x00\x00", installer: none, want: "\x00\x00\x00", says: "is empty or damaged", refuses: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			key := root + keyFile
			if c.key != none {
				writeTestFile(t, key, c.key)
			}
			if c.folder {
				if err := os.MkdirAll(filepath.Dir(key), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if c.installer != none {
				writeTestFile(t, root+"/etc/scuro/installer", c.installer)
			}
			if c.used {
				writeTestFile(t, root+"/var/lib/scuro/kernels/cpu/current.json", "{}\n")
			}
			out, err := hostSetup(t, root, "setup_release_keys "+kernelKey+" "+imageKey+" >/dev/null")
			if (err != nil) != c.refuses || !strings.Contains(out, c.says) || (c.says == "" && out != "") {
				t.Errorf("%v: %s", err, out)
			}
			got, err := os.ReadFile(key)
			if errors.Is(err, fs.ErrNotExist) {
				got = []byte(none)
			}
			if string(got) != c.want {
				t.Errorf("the key is %q", got)
			}
			if !c.refuses {
				return
			}
			// Both printed ways work.
			for _, way := range []string{"To trust the Scuro release key again: sudo ", "To stop trusting it: sudo "} {
				_, command, found := strings.Cut(out, way)
				command, _, _ = strings.Cut(command, "\n")
				if !found {
					t.Fatalf("%q is missing: %s", way, out)
				}
				if out, err := hostSetup(t, root, "$SU "+command+" && setup_release_keys "+kernelKey+" "+imageKey); err != nil || strings.Contains(out, "kernel") {
					t.Errorf("after %s: %v: %s", command, err, out)
				}
				if got, err := os.ReadFile(key); (err == nil && string(got) == good) != strings.HasPrefix(way, "To trust") {
					t.Errorf("after %s: the key is %q", command, got)
				}
				if err := os.RemoveAll(filepath.Dir(key)); err != nil {
					t.Fatal(err)
				}
				if c.key != none {
					writeTestFile(t, key, c.key)
				}
			}
		})
	}
}

// A package file that was cut off must not become a trusted key.
func TestReleaseKeySourceIsDamaged(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root+"/empty.pub", "")
	out, err := hostSetup(t, root, `setup_release_keys "$SCURO_TEST_ROOT/empty.pub" `+imageKey)
	if err == nil || !strings.Contains(out, "is damaged. Install Scuro again from a new download") {
		t.Errorf("%v: %s", err, out)
	}
	if _, err := os.Stat(root + "/etc/scuro/kernel-keys"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a key directory was made: %v", err)
	}
}

// Ports that were opened earlier stay open on a reinstall. Settings that a power
// cut emptied stop no install: the firewall starts closed.
func TestFirewallKeepsSavedSettings(t *testing.T) {
	for _, c := range []struct{ saved, arg, says string }{
		{"{}\n", "-saved /etc/scuro/firewall.json -settings-out", ""},
		{"", "-saved  -settings-out", "The saved firewall settings were empty"},
	} {
		root := t.TempDir()
		writeTestFile(t, root+"/etc/scuro/firewall.json", c.saved)
		out, err := hostSetup(t, root, `setup_firewall "$CLI" 990 0 /usr/sbin/nft 0 "$TMP"`)
		if err != nil || !strings.Contains(out, c.says) || (c.says == "" && out != "") {
			t.Errorf("%v: %s", err, out)
		}
		if args := readTestFile(t, root+"/firewall-args"); !strings.Contains(args, c.arg) {
			t.Errorf("scuro got %s", args)
		}
	}
}

func TestSetupKeepsFilesOfTheHost(t *testing.T) {
	root := t.TempDir()
	const policy, local = "/etc/scuro/policies/debian.json", "/etc/apparmor.d/local/usr.bin.swtpm"
	writeTestFile(t, root+policy, "{}\n")
	if out, err := hostSetup(t, root, "setup_debian_policy ../images/debian/policy.json"); err != nil || out != "kept\n" {
		t.Errorf("%v: %s", err, out)
	}
	writeTestFile(t, root+policy, "") // a power failure
	if out, err := hostSetup(t, root, "setup_debian_policy ../images/debian/policy.json"); err != nil || out != "installed\n" {
		t.Errorf("%v: %s", err, out)
	}

	writeTestFile(t, root+swtpmProfile, "include if exists <local/usr.bin.swtpm>\n")
	writeTestFile(t, root+local, "  /first r,\n# BEGIN scuro\n  /old r,\n# END scuro\n  /last\\n r,\n")
	for range 2 {
		if out, err := hostSetup(t, root, "setup_swtpm_apparmor apparmor/swtpm-scuro || [ $? -eq 2 ]"); err != nil {
			t.Errorf("%v: %s", err, out)
		}
		if got := readTestFile(t, root+local); got != "  /first r,\n  /last\\n r,\n"+readTestFile(t, "apparmor/swtpm-scuro") {
			t.Errorf("the swtpm rules are\n%s", got)
		}
	}
}
