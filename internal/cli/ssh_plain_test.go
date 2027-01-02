package cli

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"scuro/internal/daemon"
	"scuro/internal/helperipc"
)

// plainSettings is what ssh -G prints without settings of the user, shortened.
const plainSettings = "user ann\ncontrolmaster false\nclearallforwardings no\nforwardx11 no\ntunnel false\nenableescapecommandline no\nforwardagent no\n"

func TestSSHLoginIsNothingMore(t *testing.T) {
	old := sshSettings
	t.Cleanup(func() { sshSettings = old })
	settings, fail := plainSettings, error(nil)
	var asked []string
	sshSettings = func(_ string, args []string) (string, error) { asked = args; return settings, fail }
	login := func(a sshArgs, port int) (bool, bool) {
		a.name = "web"
		opts, more := sshLogin("ssh", a, port)
		return opts != nil, more
	}
	boot := sshArgs{instance: "ABC", user: "ann"}
	if can, more := login(boot, 22); !can || more {
		t.Errorf("a login without settings: %v %v", can, more)
	}
	if got := strings.Join(asked, " "); !strings.HasPrefix(got, "-G ") || !strings.HasSuffix(got, "-l ann web.scuro") {
		t.Errorf("ssh got %q", got)
	}
	// Options of ssh that only change the terminal or the output.
	for _, rest := range [][]string{{"-t", "top"}, {"-tt", "-q", "--", "-L"}, {"uptime", "-L", "80:x:80"}} {
		a := boot
		a.rest = rest
		if can, more := login(a, 2222); !can || more {
			t.Errorf("%q is not a login", rest)
		}
	}
	// A tunnel, a shared connection or an option with a value is no login, also
	// while the network is blocked.
	for _, rest := range [][]string{{"-L", "80:x:80"}, {"-tL80:x:80"}, {"-W", "x:80"}, {"-S", "/s", "id"}, {"-M"}, {"-A"}, {"-o", "Tunnel=yes"}} {
		a := boot
		a.rest = rest
		if can, _ := login(a, 22); can {
			t.Errorf("%q counts as a login", rest)
		}
	}
	// Neither is a port that a guest or a person only calls SSH.
	if can, _ := login(boot, 8022); can {
		t.Error("another port counts as a login")
	}
	if can, _ := login(sshArgs{}, 22); can {
		t.Error("a login without the boot")
	}
	// The settings of the user can ask for more.
	for _, line := range []string{"localforward 8080 [localhost]:80", "remoteforward 1 x", "dynamicforward 1080", "forwardagent yes", "forwardagent /run/agent", "forwardx11 yes", "tunnel point-to-point", "enableescapecommandline yes"} {
		key, _, _ := strings.Cut(line, " ")
		settings = line + "\n"
		for l := range strings.Lines(plainSettings) {
			if !strings.HasPrefix(l, key+" ") {
				settings += l
			}
		}
		if can, more := login(boot, 22); !can || !more {
			t.Errorf("%s: %v %v", line, can, more)
		}
	}
	settings = ""
	if _, more := login(boot, 22); !more {
		t.Error("an ssh that prints no settings counts as plain")
	}
	settings, fail = plainSettings, errors.New("unknown option -- G")
	if _, more := login(boot, 22); !more {
		t.Error("an ssh without -G counts as plain")
	}
}

// With tunnels in the settings of the user, the session is a forward. While the
// network of the VM is blocked, it is a login without them, and says so.
func TestSSHSessionDuringNetworkBlock(t *testing.T) {
	oldFind, oldSettings, oldExec := findSSH, sshSettings, execSSH
	t.Cleanup(func() { findSSH, sshSettings, execSSH = oldFind, oldSettings, oldExec })
	findSSH = func() (string, error) { return "/usr/bin/ssh", nil }
	settings := plainSettings
	sshSettings = func(string, []string) (string, error) { return settings, nil }
	var argv []string
	execSSH = func(_ string, a []string) error { argv = a; return errors.New("stop") }
	scriptedDaemon(t, func(helperipc.Request) helperipc.Response { return helperipc.Response{} })
	run := func(blocks ...string) (string, string) {
		var errb bytes.Buffer
		sshSession("/scuro", sshArgs{name: "web", noWait: true, user: "ann", rest: []string{"id"}},
			helperipc.VMInfo{Name: "web", Instance: "ABC", HostPorts: []int{22}, NetworkBlocks: blocks}, &errb)
		return strings.Join(argv, " "), errb.String()
	}
	const login, forward = "forward -stdio -login -instance ABC web 22 ", "forward -stdio -instance ABC web 22 "
	if got, _ := run(); !strings.Contains(got, login) || !strings.Contains(got, "ControlPath=none") || !strings.Contains(got, "ClearAllForwardings=yes") {
		t.Errorf("plain: %s", got)
	}
	settings = "localforward 8080 x\n" + plainSettings
	if got, _ := run(); !strings.Contains(got, forward) || strings.Contains(got, "ClearAllForwardings") {
		t.Errorf("with a tunnel: %s", got)
	}
	if got, _ := run(helperipc.NetworkBlockUser); !strings.Contains(got, forward) {
		t.Errorf("during another block: %s", got)
	}
	// ~C in a session opens tunnels too. An ssh before 9.2 always has it.
	for name, c := range map[string]struct{ settings, option string }{
		"command line": {strings.Replace(plainSettings, "enableescapecommandline no", "enableescapecommandline yes", 1), "-o EnableEscapeCommandline=no "},
		"older ssh":    {strings.Replace(plainSettings, "enableescapecommandline no\n", "", 1), "-o EscapeChar=none "},
		"no settings":  {"", "-o EscapeChar=none "},
	} {
		settings = c.settings
		if got, _ := run(); !strings.Contains(got, forward) || strings.Contains(got, "Escape") {
			t.Errorf("%s: %s", name, got)
		}
		if got, _ := run(helperipc.NetworkBlockVM); !strings.Contains(got, login) || !strings.Contains(got, c.option) {
			t.Errorf("%s, during the block: %s", name, got)
		}
	}
	settings = plainSettings
	if got, _ := run(helperipc.NetworkBlockVM); !strings.Contains(got, login) || !strings.Contains(got, "-o EnableEscapeCommandline=no ") {
		t.Errorf("plain, during the block: %s", got)
	}
	settings = "localforward 8080 x\n" + plainSettings
	got, text := run(helperipc.NetworkBlockVM)
	if !strings.Contains(got, login) || !strings.Contains(got, "ClearAllForwardings=yes") || !strings.Contains(text, "SSH opens no tunnels") {
		t.Errorf("during the block: %s\n%s", got, text)
	}
}

func TestControlNetworkOfOneVM(t *testing.T) {
	d := typedSecretBackend(t)
	uid := os.Getuid()
	d.Controls = daemon.OpenControls(t.TempDir())
	d.Helper = &controlCLIHelper{vm: helperipc.VMInfo{Name: "test", Instance: "exact-instance", OwnerUID: &uid, State: helperipc.StateRunning}}
	invoke := func(args ...string) (int, string, string) {
		t.Helper()
		var out, errb bytes.Buffer
		rc := controlCmd(args, strings.NewReader("yes\n"), &out, &errb)
		return rc, out.String(), errb.String()
	}
	for _, args := range [][]string{{"network", "block", "-y", "-all", "test"}, {"network", "block", "-y", "test", "more"}, {"vms", "pause", "-y", "test"},
		{"network", "block", "-y", "-instance", "exact-instance"}, {"network", "block", "-y", "-instance", "", "test"}, {"status", "test"}} {
		if rc, _, _ := invoke(args...); rc != 2 {
			t.Errorf("accepted %q", args)
		}
	}
	if rc, _, e := invoke("network", "block", "test"); rc != 1 || !strings.Contains(e, "Confirm") {
		t.Errorf("without a terminal: %d %s", rc, e)
	}
	if rc, _, e := invoke("network", "block", "-y", "-instance", "OLD", "test"); rc != 1 || !strings.Contains(e, "restarted or was replaced") {
		t.Errorf("another boot: %d %s", rc, e)
	}
	if rc, _, e := invoke("network", "block", "-y", "none"); rc != 1 || !strings.Contains(e, "is not running") {
		t.Errorf("unknown VM: %d %s", rc, e)
	}
	if d.Controls.VMBlocked("exact-instance") || d.Controls.TrafficBlocked(uid) {
		t.Fatal("a refused command changed something")
	}
	if rc, out, e := invoke("network", "block", "@test", "-y"); rc != 0 || !strings.Contains(out, "Blocked the network of test") || !d.Controls.VMBlocked("exact-instance") || d.Controls.TrafficBlocked(uid) {
		t.Fatalf("%d %s %s", rc, out, e)
	}
	if rc, out, _ := invoke("status"); rc != 0 || !strings.Contains(out, "test  Running  Network blocked") {
		t.Errorf("status:\n%s", out)
	}
	if rc, _, e := invoke("network", "block", "-y"); rc != 0 {
		t.Fatal(e)
	}
	if rc, out, e := invoke("network", "restore", "-y", "test"); rc != 0 || !strings.Contains(out, "Another network block stays in place") || d.Controls.VMBlocked("exact-instance") || !d.Controls.TrafficBlocked(uid) {
		t.Errorf("%d %s %s", rc, out, e)
	}
}

// scp never forwards an agent or opens a tunnel, so a copy on a port of SSH
// goes on during the block.
func TestCpOverSSHIsALogin(t *testing.T) {
	a := cpArgs{paths: []string{"x", "web:/tmp/"}}
	got := cpArgv("/scuro", a, "", loginProxy("/scuro", "web", "ABC", 22))
	if text := strings.Join(got, " "); !strings.Contains(text, "ProxyCommand='/scuro' forward -stdio -login -instance ABC web 22 ") || !slices.Contains(got, "Tunnel=no") || !slices.Contains(got, "ControlPath=none") {
		t.Errorf("scp got %s", text)
	}
}
