package cli

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

// scriptedDaemon answers every request with answer and records the ops it got.
func scriptedDaemon(t *testing.T, answer func(helperipc.Request) helperipc.Response) func() []string {
	t.Helper()
	return scriptedDaemonLists(t, answer, false)
}

// watchRecords are what the scripted daemon sends after it accepts OpWatch.
var watchRecords []helperipc.WatchRecord

// watchOpen, when it is not nil, keeps that stream open until it is closed.
var watchOpen chan struct{}

// hangUp as the error closes the connection without an answer.
const hangUp = "hang up"

// scriptedDaemonLists is scriptedDaemon; with lists, answer also answers
// the lookups of VM operands, and they are recorded too.
func scriptedDaemonLists(t *testing.T, answer func(helperipc.Request) helperipc.Response, lists bool) func() []string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "scuro-ask-")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", filepath.Join(dir, "d.sock"))
	if err != nil {
		t.Fatal(err)
	}
	old := app.DaemonSocket
	app.DaemonSocket = filepath.Join(dir, "d.sock")
	t.Cleanup(func() { app.DaemonSocket = old; l.Close(); os.RemoveAll(dir) })
	var mu sync.Mutex
	var ops []string
	open := watchOpen
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var req helperipc.Request
				if proto.ReadMax(c, daemon.TypeRequest, &req, helperipc.MaxFrame) != nil {
					return
				}
				if !lists && reflect.DeepEqual(req, helperipc.Request{Op: helperipc.OpList, All: true}) {
					// The lookup of a VM operand: no VMs, so a
					// hostname goes through as typed.
					proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{}, helperipc.MaxFrame)
					return
				}
				mu.Lock()
				ops = append(ops, req.Op)
				mu.Unlock()
				resp := answer(req)
				if resp.Error != hangUp {
					proto.WriteMax(c, daemon.TypeResponse, resp, helperipc.MaxFrame)
				}
				if req.Op == helperipc.OpWatch && resp.Error == "" {
					for _, r := range watchRecords {
						proto.WriteMax(c, daemon.TypeWatch, r, helperipc.MaxFrame)
					}
					if open != nil {
						<-open
					}
				}
			}()
		}
	}()
	return func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), ops...) }
}

// Removing a VM, a vault or a secret asks first. A script has no terminal, so
// it must say -y, and without it nothing is sent.
func TestRemovalsAskBeforeTheyRun(t *testing.T) {
	ops := scriptedDaemon(t, func(helperipc.Request) helperipc.Response { return helperipc.Response{} })
	run := map[string]func(args ...string) (int, string){
		"rm": func(a ...string) (int, string) {
			var out, errs bytes.Buffer
			rc := nameCmd(helperipc.OpRemove, "Usage: scuro rm [-y] NAME\n", a, &out, &errs)
			return rc, out.String() + errs.String()
		},
		"vault rm": func(a ...string) (int, string) {
			var out, errs bytes.Buffer
			rc := vaultCmd(append([]string{"rm"}, a...), &out, &errs)
			return rc, out.String() + errs.String()
		},
		"secret rm": func(a ...string) (int, string) {
			var out, errs bytes.Buffer
			rc := SecretCmd(append([]string{"rm"}, a...), &out, &errs)
			return rc, out.String() + errs.String()
		},
	}
	removing := map[string]string{"rm": helperipc.OpRemove, "vault rm": helperipc.OpVaultRemove, "secret rm": helperipc.OpSecretRemove}
	for name, f := range run {
		t.Run(name+" without a terminal", func(t *testing.T) {
			before := len(ops())
			rc, out := f("demo")
			if rc != 2 || !strings.Contains(out, "Run it in a terminal to confirm, or add -y") {
				t.Fatalf("rc=%d %q", rc, out)
			}
			for _, op := range ops()[before:] {
				if op == removing[name] {
					t.Fatalf("%s was sent without a question", op)
				}
			}
		})
		t.Run(name+" with -y", func(t *testing.T) {
			before := len(ops())
			if rc, out := f("-y", "demo"); rc != 0 {
				t.Fatalf("rc=%d %q", rc, out)
			}
			sent := false
			for _, op := range ops()[before:] {
				sent = sent || op == removing[name]
			}
			if !sent {
				t.Fatalf("%v: %s was not sent", ops()[before:], removing[name])
			}
		})
		t.Run(name+" rejects other options", func(t *testing.T) {
			if rc, _ := f("-f", "demo"); rc != 2 {
				t.Fatalf("rc=%d", rc)
			}
		})
	}
}

func TestSecretResetNeedsRootAndAnswer(t *testing.T) {
	ops := scriptedDaemon(t, func(helperipc.Request) helperipc.Response { return helperipc.Response{SecretsLocked: true} })
	var out, errs bytes.Buffer
	rc := secretReset([]string{"-q"}, strings.NewReader(""), &out, &errs)
	if rc != 2 {
		t.Fatalf("an unknown option: rc=%d", rc)
	}
	if os.Geteuid() != 0 {
		if rc := secretReset([]string{"-y"}, strings.NewReader(""), &out, &errs); rc != 1 || !strings.Contains(errs.String(), "sudo scuro secret reset") {
			t.Fatalf("a user: rc=%d %q", rc, errs.String())
		}
		return
	}
	out.Reset()
	errs.Reset()
	if rc := secretReset(nil, strings.NewReader("y\n"), &out, &errs); rc != 2 || !strings.Contains(errs.String(), "terminal") {
		t.Fatalf("no terminal and no -y: rc=%d %q", rc, errs.String())
	}
	for _, op := range ops() {
		if op == helperipc.OpSecretReset {
			t.Fatal("a reset was sent without an answer")
		}
	}
}

// A removed VM leaves its vault and the disk of an imported VM behind. The result says so.
func TestRemoveNamesWhatStays(t *testing.T) {
	scriptedDaemon(t, func(req helperipc.Request) helperipc.Response {
		switch req.Op {
		case helperipc.OpVaults:
			return helperipc.Response{Vaults: []helperipc.VaultInfo{{Name: "demo", MiB: 2048}, {Name: "other", MiB: 64}}}
		case helperipc.OpDisks:
			return helperipc.Response{Disks: []helperipc.DiskInfo{{Name: "demo", Bytes: 8 << 30}}}
		}
		return helperipc.Response{}
	})
	var out, errs bytes.Buffer
	if rc := nameCmd(helperipc.OpRemove, "Usage: scuro rm [-y] NAME\n", []string{"-y", "demo"}, &out, &errs); rc != 0 {
		t.Fatalf("rc=%d %s", rc, &errs)
	}
	for _, want := range []string{"Removed the saved VM demo and its policy", "Vault", "Kept, 2 GiB", "scuro vault rm demo", "Disk", "Kept, 8.0 GiB", "scuro disk rm demo"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in\n%s", want, &out)
		}
	}
	if strings.Contains(out.String(), "64") {
		t.Errorf("the vault of another VM was named:\n%s", &out)
	}
	out.Reset()
	if rc := nameCmd(helperipc.OpRemove, "Usage: scuro rm [-y] NAME\n", []string{"-y", "plain"}, &out, &errs); rc != 0 || strings.Contains(out.String(), "Kept") {
		t.Fatalf("rc=%d\n%s", rc, &out)
	}
}

// A VM that is made again under the same name gets a new ssh key, so removing it drops the pin.
func TestRemoveForgetsThePinnedKey(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen is not installed")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	keepDisk := true
	scriptedDaemon(t, func(req helperipc.Request) helperipc.Response {
		if req.Op == helperipc.OpDisks && keepDisk {
			return helperipc.Response{Disks: []helperipc.DiskInfo{{Name: "demo", Bytes: 1 << 30}}}
		}
		return helperipc.Response{}
	})
	known, err := knownHostsPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(known), 0o700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(home, "host")
	if out, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(pub))
	lines := "demo.scuro " + fields[0] + " " + fields[1] + "\nother.scuro " + fields[0] + " " + fields[1] + "\n"
	if err := os.WriteFile(known, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	// The imported disk stays, and so does the pin of the key it holds.
	var out, errs bytes.Buffer
	if rc := nameCmd(helperipc.OpRemove, "Usage: scuro rm [-y] NAME\n", []string{"-y", "demo"}, &out, &errs); rc != 0 {
		t.Fatalf("rc=%d %s", rc, &errs)
	}
	if left, _ := os.ReadFile(known); strings.Contains(out.String(), "Forgot") || !strings.Contains(string(left), "demo.scuro") {
		t.Fatalf("the pin went with a kept disk:\n%s\n%s", &out, left)
	}
	// With no storage left, the pin goes too.
	keepDisk = false
	out.Reset()
	if rc := nameCmd(helperipc.OpRemove, "Usage: scuro rm [-y] NAME\n", []string{"-y", "demo"}, &out, &errs); rc != 0 {
		t.Fatalf("rc=%d %s", rc, &errs)
	}
	if !strings.Contains(out.String(), "Removed the saved SSH host key of demo") {
		t.Errorf("no note:\n%s", &out)
	}
	left, _ := os.ReadFile(known)
	if strings.Contains(string(left), "demo.scuro") || !strings.Contains(string(left), "other.scuro") {
		t.Errorf("known hosts after removal:\n%s", left)
	}
}
