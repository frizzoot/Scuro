package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/helperipc"
)

func TestPolicyCheck(t *testing.T) {
	var out, errb bytes.Buffer
	if rc := run([]string{"policy", "check", "testdata/policies/cpu-agent.json"}, &out, &errb); rc != 0 {
		t.Fatalf("rc=%d stderr=%s", rc, errb.String())
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte(`{"version":1,"name":"x","bogus":1}`), 0o600)
	errb.Reset()
	if rc := run([]string{"policy", "check", bad}, &out, &errb); rc != 1 || !strings.Contains(errb.String(), "bogus") {
		t.Fatalf("rc=%d stderr=%s", rc, errb.String())
	}
}

func TestFindPolicy(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "web.json"), []byte("{}"), 0o600)
	if p, err := app.FindPolicy("web", []string{"/nonexistent", d}); err != nil || p != filepath.Join(d, "web.json") {
		t.Fatalf("got %q, %v", p, err)
	}
	if _, err := app.FindPolicy("db", []string{d}); err == nil {
		t.Fatal("missing policy must fail")
	}
	for _, bad := range []string{"../web", "a/b", ".hidden", "", "UP"} {
		if _, err := app.FindPolicy(bad, []string{d}); err == nil {
			t.Fatalf("%q must be refused", bad)
		}
	}
}

func TestCreateFromUsesPolicyDirs(t *testing.T) {
	d := t.TempDir()
	t.Setenv("SCURO_POLICY_PATH", d)
	var out, errb bytes.Buffer
	if rc := run([]string{"create", "-from", "nope", "Nope"}, &out, &errb); rc != 1 || !strings.Contains(errb.String(), "No policy nope.json") {
		t.Fatalf("rc=%d stderr=%s", rc, errb.String())
	}
	if rc := run([]string{"create", "-from", "nope", "A", "B"}, &out, &errb); rc != 2 {
		t.Fatalf("two labels must be a usage error, rc=%d", rc)
	}
	// run is gone, with no alias that would start something else.
	out.Reset()
	errb.Reset()
	if rc := run([]string{"run", "-name", "nope"}, &out, &errb); rc != 2 || strings.Contains(errb.String(), "policy") {
		t.Fatalf("run: rc=%d stderr=%s", rc, errb.String())
	}
}

func TestPickSSHPort(t *testing.T) {
	for _, c := range []struct {
		in   []int
		want int
		ok   bool
	}{{[]int{2222, 8080}, 2222, true}, {[]int{22, 2222}, 22, true}, {[]int{9000}, 9000, true}, {nil, 0, false}, {[]int{1, 2}, 0, false}} {
		got, err := pickSSHPort(c.in)
		if (err == nil) != c.ok || got != c.want {
			t.Fatalf("%v: got %d, %v", c.in, got, err)
		}
	}
}

// The list hides the host ports of another user's VM. SSH says whose VM it
// is, and completion does not offer it.
func TestHiddenHostPorts(t *testing.T) {
	mine, other := os.Getuid(), os.Getuid()+1
	own := helperipc.VMInfo{Name: "own", Owner: "me", OwnerUID: &mine, State: helperipc.StateRunning, HostPorts: []int{2222}}
	theirs := helperipc.VMInfo{Name: "theirs", Owner: "bob", OwnerUID: &other, State: helperipc.StateRunning}
	resp := &helperipc.Response{VMs: []helperipc.VMInfo{own, theirs}}
	if got := completionResponse("ssh-vm", completionState{}, resp); !slices.Equal(got, []string{"own"}) {
		t.Errorf("SSH names: %v", got)
	}
	if got := completionResponse("port", completionState{positionals: []string{"own"}}, resp); !slices.Equal(got, []string{"2222"}) {
		t.Errorf("own ports: %v", got)
	}
	if got := completionResponse("port", completionState{positionals: []string{"theirs"}}, resp); len(got) != 0 {
		t.Errorf("ports of another user's VM: %v", got)
	}
	if port, err := sshPortOf(own, 0); err != nil || port != 2222 {
		t.Errorf("own VM: %d %v", port, err)
	}
	if mine == 0 {
		return // root sees every port, so an empty list means none
	}
	if _, err := sshPortOf(theirs, 0); err == nil || !strings.Contains(err.Error(), "theirs belongs to bob") {
		t.Errorf("another user's VM: %v", err)
	}
}

func TestSSHArgv(t *testing.T) {
	scriptedDaemon(t, func(helperipc.Request) helperipc.Response { return helperipc.Response{} })
	a, err := parseSSH([]string{"-user", "scuro", "-i", "/k", "pi-box", "uname", "-a"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(sshArgv("/usr/bin/scuro", a, 2222, ""), " ")
	want := "ssh -o ProxyCommand='/usr/bin/scuro' forward -stdio pi-box 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -l scuro -i /k -o IdentitiesOnly=yes pi-box.scuro uname -a"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if _, err := parseSSH([]string{"-user", "x"}, io.Discard); err == nil {
		t.Fatal("missing NAME must fail")
	}
	pinned := strings.Join(sshArgv("/usr/bin/scuro", a, 2222, "/k/known_hosts"), " ")
	if !strings.Contains(pinned, "StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/k/known_hosts") {
		t.Fatalf("pinned: %s", pinned)
	}
}

func TestLifecycleUsage(t *testing.T) {
	// The daemon lists no VMs: a hostname goes through to the command,
	// which reports the usage error.
	scriptedDaemon(t, func(helperipc.Request) helperipc.Response { return helperipc.Response{} })
	for _, args := range [][]string{
		{"stop"}, {"stop", "-t", "0", "x"}, {"stop", "-t", "999", "x"}, {"stop", "a", "b"},
		{"restart"}, {"pause"}, {"resume", "a", "b"}, {"start"}, {"rm", "-f"},
		{"clone", "a"}, {"clone", "-base", "x", "a", "B"}, {"clone", "-definition", "x", "-base", "y", "a", "B"}, {"clone", "-definition", "", "a", "B"},
		{"clone", "-dry-run", "-project", "p", "a", "B"}, {"rename", "a"}, {"ps", "x"},
	} {
		var out, errb bytes.Buffer
		if rc := run(args, &out, &errb); rc != 2 {
			t.Errorf("%v: rc=%d, want 2 (stderr %s)", args, rc, errb.String())
		}
	}
}

func TestPruneCandidates(t *testing.T) {
	got := app.PruneCandidates([]helperipc.ImageInfo{{Name: "a"}, {Name: "b", Error: "unsigned"}, {Name: "c", Error: "rollback"}})
	if len(got) != 2 || got[0] != "b" || got[1] != "c" {
		t.Fatalf("got %v", got)
	}
}

func TestImageRemovalTextSaysWhy(t *testing.T) {
	why := imageProblems([]helperipc.ImageInfo{{Name: "a"}, {Name: "b", Error: "the signature is\x1b not valid"}})
	if got, want := imageRemovalText([]string{"b"}, why), "Remove 1 image:\n  b: The signature is"; !strings.HasPrefix(got, want) || strings.Contains(got, "\x1b") {
		t.Errorf("prune review: %q", got)
	}
	if got := imageRemovalText([]string{"a", "c"}, nil); got != "Remove 2 images:\n  a\n  c\n" {
		t.Errorf("rm review: %q", got)
	}
}

func TestParseSSHModes(t *testing.T) {
	scriptedDaemon(t, func(helperipc.Request) helperipc.Response { return helperipc.Response{} })
	for _, ok := range [][]string{{"-check"}, {"-check", "a"}, {"-setup"}, {"-config"}, {"-stdio", "a.scuro"}, {"-stdio", "-port", "22", "a"}} {
		if _, err := parseSSH(ok, io.Discard); err != nil {
			t.Errorf("%v: %v", ok, err)
		}
	}
	for _, bad := range [][]string{{"-check", "a", "b"}, {"-setup", "a"}, {"-stdio"}, {"-check", "-setup"}, {"-stdio", "-l"}, {"-user", "x", "-check"}, {"-instance", "", "a"}} {
		if _, err := parseSSH(bad, io.Discard); err == nil {
			t.Errorf("%v must fail", bad)
		}
	}
	a, _ := parseSSH([]string{"pi-box.scuro", "ls"}, io.Discard)
	if a.name != "pi-box" {
		t.Fatalf("name %q", a.name)
	}
}

func TestMergeSSHConfig(t *testing.T) {
	block := sshConfigBlock("/usr/bin/scuro", true)
	got, err := mergeSSHConfig("Host x\n  User y", block)
	if err != nil || !strings.HasPrefix(got, app.SSHBlockBegin) || !strings.HasSuffix(got, app.SSHBlockEnd+"\n\nHost x\n  User y\n") {
		t.Fatalf("top: %q %v", got, err)
	}
	if strings.Contains(got, "Host *\n") {
		t.Fatalf("no reset line needed: %q", got)
	}
	again, _ := mergeSSHConfig(got, block)
	if again != got {
		t.Fatalf("not idempotent: %q", again)
	}
	moved, _ := mergeSSHConfig("Host z\n\n"+got, sshConfigBlock("/opt/scuro", true))
	if strings.Count(moved, app.SSHBlockBegin) != 1 || !strings.Contains(moved, "/opt/scuro") || !strings.HasPrefix(moved, app.SSHBlockBegin) || strings.Contains(moved, "/usr/bin/scuro") || !strings.Contains(moved, "Host z\n") {
		t.Fatalf("replace: %q", moved)
	}
	// An old block at the end of the file moves to the top.
	old := "Host * \n  User me\n\n" + block
	m, _ := mergeSSHConfig(old, block)
	if !strings.HasPrefix(m, app.SSHBlockBegin) || strings.Count(m, app.SSHBlockBegin) != 1 || !strings.HasSuffix(m, "User me\n") {
		t.Fatalf("move: %q", m)
	}
	// Settings above the first Host line stay global.
	g, _ := mergeSSHConfig("AddKeysToAgent yes\nHost a\n", block)
	if !strings.Contains(g, "Host *\n"+app.SSHBlockEnd+"\n\nAddKeysToAgent yes\n") {
		t.Fatalf("global: %q", g)
	}
	if again, _ := mergeSSHConfig(g, block); again != g {
		t.Fatalf("global not idempotent: %q", again)
	}
	if c, _ := mergeSSHConfig("# note\nHost a\n", block); strings.Contains(c, "Host *\n") {
		t.Fatalf("comments are not settings: %q", c)
	}
	if _, err := mergeSSHConfig(app.SSHBlockBegin+"\nHost a\n", block); err == nil {
		t.Fatal("unterminated block must fail")
	}
}

func TestUnmergeSSHConfig(t *testing.T) {
	block := sshConfigBlock("/usr/bin/scuro", true)
	for _, orig := range []string{"", "Host x\n  User y\n", "AddKeysToAgent yes\nHost a\n", "# note\nHost a\n  User b\n"} {
		merged, err := mergeSSHConfig(orig, block)
		if err != nil {
			t.Fatal(err)
		}
		got, found, err := unmergeSSHConfig(merged)
		if err != nil || !found || got != orig {
			t.Errorf("round trip of %q: %q found=%v err=%v", orig, got, found, err)
		}
	}
	if got, found, _ := unmergeSSHConfig("Host z\n"); found || got != "Host z\n" {
		t.Errorf("no block: %q %v", got, found)
	}
	if got, _, _ := unmergeSSHConfig("Host z\n\n" + block + "\nHost y\n"); got != "Host z\n\nHost y\n" {
		t.Errorf("middle: %q", got)
	}
	if _, _, err := unmergeSSHConfig(app.SSHBlockBegin + "\nHost a\n"); err == nil {
		t.Error("unterminated block must fail")
	}
	for _, bad := range [][]string{{"-remove"}, {"-setup", "-remove", "-user", "u"}, {"-setup", "-remove", "x"}} {
		if _, err := parseSSH(bad, io.Discard); err == nil {
			t.Errorf("%v must fail", bad)
		}
	}
	if a, err := parseSSH([]string{"-setup", "-remove"}, io.Discard); err != nil || !a.remove {
		t.Errorf("-setup -remove: %v", err)
	}
}

func TestSSHPinning(t *testing.T) {
	if b := sshConfigBlock("/x/scuro", true); !strings.Contains(b, "accept-new") || !strings.Contains(b, knownHostsConfig) || strings.Index(b, "Match host") > strings.Index(b, "Host *.scuro") || !strings.Contains(b, "ssh -pinned %h") {
		t.Fatalf("pinned block: %q", b)
	}
	if b := sshConfigBlock("/x/scuro", false); !strings.Contains(b, "StrictHostKeyChecking no") || !strings.Contains(b, "/dev/null") || strings.Contains(b, "Match") || strings.Contains(b, "accept-new") {
		t.Fatalf("unpinned block: %q", b)
	}
	if o := strings.Join(sshOpts("p", "/k"), " "); !strings.Contains(o, "UserKnownHostsFile=/k") || !strings.Contains(o, "accept-new") {
		t.Fatalf("opts: %q", o)
	}
	for _, bad := range [][]string{{"-forget"}, {"-forget", "a", "b"}, {"-check", "-no-pin"}, {"-pinned"}} {
		if _, err := parseSSH(bad, io.Discard); err == nil {
			t.Errorf("%v must fail", bad)
		}
	}
	if a, err := parseSSH([]string{"-forget", "a.scuro"}, io.Discard); err != nil || !a.forget || a.name != "a" {
		t.Fatalf("forget: %+v %v", a, err)
	}
}

func TestPlainText(t *testing.T) {
	if got := plainText("SSH-2.0-Open\x1b[31mSSH\r\n", 60); got != "SSH-2.0-Open[31mSSH" {
		t.Fatalf("got %q", got)
	}
}

func TestWriteCards(t *testing.T) {
	cards := []helperipc.GPUCard{
		{Addr: "0000:01:00.0", ID: "10de:2484", Group: 1, Driver: "vfio-pci", State: helperipc.CardHeld, Holder: "llm"},
		{Addr: "0000:02:00.0", ID: "10de:2484", Group: 2, Driver: "nvidia", State: helperipc.CardHost},
	}
	var b bytes.Buffer
	writeCards(&b, cards)
	want := "0000:01:00.0 id=10de:2484 group=1 driver=vfio-pci state=held holder=llm\n0000:02:00.0 id=10de:2484 group=2 driver=nvidia state=host\n"
	if b.String() != want {
		t.Fatalf("got %q", b.String())
	}
	if n := cardNote(cards[1]); !strings.Contains(n, "scuro gpu take") {
		t.Fatalf("host note: %q", n)
	}
	if n := cardNote(cards[0]); n != "in use by llm" {
		t.Fatalf("held note: %q", n)
	}
}

func TestImportOCIUsage(t *testing.T) {
	var out, errb bytes.Buffer
	if code := importOCICmd(nil, strings.NewReader(""), &out, &errb); code != 2 || !strings.Contains(errb.String(), "docker save") {
		t.Errorf("code %d, stderr %q", code, errb.String())
	}
	errb.Reset()
	if code := importOCICmd([]string{"/nonexistent.tar"}, strings.NewReader(""), &out, &errb); code != 1 {
		t.Errorf("missing file: code %d", code)
	}
}

func TestSSHSetupCarriesALoginAndKey(t *testing.T) {
	key := filepath.Join(t.TempDir(), "box")
	os.WriteFile(key, []byte("k"), 0o600)
	user, k, err := sshLoginDefaults("scuro", key)
	if err != nil || user != "scuro" || k != key {
		t.Fatalf("defaults: %q %q %v", user, k, err)
	}
	b := sshConfigBlockFor("/x/scuro", true, user, k)
	for _, want := range []string{"User scuro", "IdentityFile " + key, "IdentitiesOnly yes", "ProxyCommand"} {
		if !strings.Contains(b, want) {
			t.Errorf("block lacks %q:\n%s", want, b)
		}
	}
	// ssh reads this line first: a quote or backslash in the path is its own.
	if b := sshConfigBlock(`/x/"a\b/scuro`, true); !strings.Contains(b, ` exec "'/x/\"a\\b/scuro' ssh -pinned %h"`+"\n") {
		t.Errorf("the path of the program is not quoted for ssh:\n%s", b)
	}
	if b := sshConfigBlock("/x/scuro", true); strings.Contains(b, "User ") || strings.Contains(b, "IdentityFile") {
		t.Errorf("a plain block names a login:\n%s", b)
	}
	for _, bad := range [][2]string{{"Bad User", ""}, {"root\nProxyCommand x", ""}, {"", filepath.Join(t.TempDir(), "missing")}, {"", "a b"}} {
		if _, _, err := sshLoginDefaults(bad[0], bad[1]); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := parseSSH([]string{"-setup", "-user", "scuro", "-i", key}, io.Discard); err != nil {
		t.Errorf("setup with login: %v", err)
	}
	if _, err := parseSSH([]string{"-setup", "-port", "22"}, io.Discard); err == nil {
		t.Error("setup with a port was accepted")
	}
}

// A policy file that names its image needs no -image; one that does not is
// refused with a hint.
func TestPolicyFileNamesItsImage(t *testing.T) {
	dir := t.TempDir()
	named := filepath.Join(dir, "gpu.json")
	os.WriteFile(named, []byte(`{"version":1,"name":"gpu","image":{"name":"debian","min_tier":"native"},"resources":{"vcpus":2,"memory_mib":512},"gpu":{"mode":"none"}}`), 0o644)
	plain := filepath.Join(dir, "plain.json")
	os.WriteFile(plain, []byte(`{"version":1,"name":"plain","image":{"min_tier":"native"},"resources":{"vcpus":2,"memory_mib":512},"gpu":{"mode":"none"}}`), 0o644)
	if tpl, err := loadTemplate(named, ""); err != nil || tpl.image != "debian" {
		t.Errorf("image.name: %q %v", tpl.image, err)
	}
	if tpl, err := loadTemplate(named, "other"); err != nil || tpl.image != "other" {
		t.Errorf("-image wins: %q %v", tpl.image, err)
	}
	if _, err := loadTemplate(plain, ""); !errors.Is(err, errNeedImage) {
		t.Errorf("no image.name: %v", err)
	}
}
