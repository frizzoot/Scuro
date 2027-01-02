package cli

import (
	"bytes"
	"io"
	"slices"
	"strings"
	"testing"
	"time"
)

// sshWorkPolicy is the work policy with SSH from this host.
var sshWorkPolicy = strings.Replace(workPolicy, `"host_exec":true`, `"listen":[{"port":22,"from":["host"]}]`, 1)

// connectFakes replaces the terminal, the ssh client, the wait for SSH and
// the ssh child, and returns the argv the child got.
func connectFakes(t *testing.T, terminal, ready bool, rc int) *[]string {
	t.Helper()
	var argv []string
	oldTerm, oldFind, oldWait, oldRun, oldExec, oldSettings := connectTerminal, findSSH, sshWait, runSSH, execSSH, sshSettings
	t.Cleanup(func() {
		connectTerminal, findSSH, sshWait, runSSH, execSSH, sshSettings = oldTerm, oldFind, oldWait, oldRun, oldExec, oldSettings
	})
	sshSettings = func(string, []string) (string, error) { return plainSettings, nil }
	connectTerminal = func(io.Writer) bool { return terminal }
	findSSH = func() (string, error) { return "/usr/bin/ssh", nil }
	sshWait = func(_, instance string, port int, _ time.Duration, _ io.Writer, _ string) bool {
		if instance != "i2" || port != 22 {
			t.Errorf("waited for instance %q port %d", instance, port)
		}
		return ready
	}
	runSSH = func(_ string, a []string) int { argv = a; return rc }
	execSSH = func(string, []string) error { t.Error("ssh replaced this process"); return io.EOF }
	return &argv
}

// Options that cannot go with -connect are usage errors, found before any
// request reaches the daemon.
func TestCreateConnectRefusesOtherModes(t *testing.T) {
	f := newFakeVMs(t)
	t.Setenv("HOME", t.TempDir())
	connectFakes(t, true, true, 0)
	pol := trialPolicy(t, sshWorkPolicy)
	for _, args := range [][]string{
		{"-connect", "-json"},
		{"-connect", "-dry-run", "-json"},
		{"-connect", "-forget-on-stop"},
		{"-connect", "-start", "-reuse-vault", "-hostname", "work"},
	} {
		var errb bytes.Buffer
		if rc := createCmd(append(args, "-image", "work", "-from", pol, "Work"), io.Discard, &errb); rc != 2 {
			t.Errorf("%q: rc %d\n%s", args, rc, errb.String())
		}
	}
	if len(f.ops) != 0 {
		t.Errorf("requests were sent: %v", f.ops)
	}
}

// A login that cannot work is found before the VM is saved: no port for
// this host, no ssh client or no terminal.
func TestCreateConnectChecksBeforeSaving(t *testing.T) {
	f := newFakeVMs(t)
	t.Setenv("HOME", t.TempDir())
	connectFakes(t, true, true, 0)
	var errb bytes.Buffer
	if rc := createCmd([]string{"-connect", "-image", "work", "-from", trialPolicy(t, workPolicy), "Work"}, io.Discard, &errb); rc != 1 || !strings.Contains(errb.String(), "Cannot connect to the new VM") {
		t.Fatalf("no host port: rc %d\n%s", rc, errb.String())
	}
	connectTerminal = func(io.Writer) bool { return false }
	errb.Reset()
	if rc := createCmd([]string{"-connect", "-image", "work", "-from", trialPolicy(t, sshWorkPolicy), "Work"}, io.Discard, &errb); rc != 1 || !strings.Contains(errb.String(), "needs an interactive terminal") {
		t.Fatalf("no terminal: rc %d\n%s", rc, errb.String())
	}
	if f.did("create") || f.did("start") || f.did("plan") {
		t.Errorf("saved or planned: %v", f.ops)
	}
	// A dry run needs no terminal and shows the connection.
	var out bytes.Buffer
	errb.Reset()
	if rc := createCmd([]string{"-dry-run", "-connect", "-image", "work", "-from", trialPolicy(t, sshWorkPolicy), "Work"}, &out, &errb); rc != 0 {
		t.Fatalf("dry run: rc %d\n%s", rc, errb.String())
	}
	if !strings.Contains(out.String(), "Start") || !strings.Contains(out.String(), "SSH on port 22") || f.did("create") {
		t.Errorf("dry run:\n%s\nops %v", out.String(), f.ops)
	}
}

// -connect saves the VM once, starts it once and logs in to the boot that
// started, by its hostname. The exit status is the session's.
func TestCreateConnectStartsOnceAndLogsInToThatBoot(t *testing.T) {
	for _, args := range [][]string{{"-connect"}, {"-start", "-connect"}} {
		f := newFakeVMs(t)
		t.Setenv("HOME", t.TempDir())
		argv := connectFakes(t, true, true, 7)
		var out, errb bytes.Buffer
		rc := createCmd(append(args, "-image", "work", "-from", trialPolicy(t, sshWorkPolicy), "My Work"), &out, &errb)
		if rc != 7 {
			t.Fatalf("%q: rc %d\n%s", args, rc, errb.String())
		}
		starts := 0
		for _, op := range f.ops {
			if op == "start" || op == "start-saved" || op == "create" {
				starts++
			}
		}
		if starts != 2 || !f.did("create") {
			t.Errorf("%q: ops %v", args, f.ops)
		}
		got := strings.Join(*argv, " ")
		if !strings.Contains(got, " -instance i2 my-work 22 ") || !slices.Contains(*argv, "my-work.scuro") {
			t.Errorf("%q: ssh %s", args, got)
		}
		if !strings.Contains(out.String(), "Started my-work") {
			t.Errorf("%q: output\n%s", args, out.String())
		}
	}
}

// When SSH does not come up, the VM stays running and the command fails:
// the create worked, the connection did not.
func TestCreateConnectLeavesTheVMRunningWhenSSHFails(t *testing.T) {
	f := newFakeVMs(t)
	t.Setenv("HOME", t.TempDir())
	argv := connectFakes(t, true, false, 0)
	var errb bytes.Buffer
	if rc := createCmd([]string{"-connect", "-image", "work", "-from", trialPolicy(t, sshWorkPolicy), "Work"}, io.Discard, &errb); rc != 1 {
		t.Fatalf("rc %d\n%s", rc, errb.String())
	}
	if *argv != nil || f.running == nil || f.did("stop") || f.did("remove") {
		t.Errorf("ssh %q running %v ops %v", *argv, f.running, f.ops)
	}
	if !strings.Contains(errb.String(), "The VM work keeps running. To connect, run scuro ssh -instance i2 @work") {
		t.Errorf("stderr:\n%s", errb.String())
	}
}
