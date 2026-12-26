package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

type controlCLIHelper struct {
	mu sync.Mutex
	vm helperipc.VMInfo
}

func (h *controlCLIHelper) Do(req helperipc.Request) (*helperipc.Response, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch req.Op {
	case helperipc.OpList:
		return &helperipc.Response{VMs: []helperipc.VMInfo{h.vm}}, nil
	case helperipc.OpPause, helperipc.OpResume:
		if req.ExpectedInstance != h.vm.Instance {
			return &helperipc.Response{Error: "wrong instance"}, nil
		}
		h.vm.State = helperipc.StateRunning
		if req.Op == helperipc.OpPause {
			h.vm.State = helperipc.StatePaused
		}
		return &helperipc.Response{}, nil
	}
	return nil, fmt.Errorf("unexpected helper op %s", req.Op)
}

func TestControlCLIUsesDaemonAndRequiresExplicitConfirmation(t *testing.T) {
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
	if rc, _, _ := invoke("network", "block"); rc == 0 || d.Controls.TrafficBlocked(uid) {
		t.Fatal("piped confirmation executed control")
	}
	if rc, out, e := invoke("status", "--json"); rc != 0 {
		t.Fatal(e)
	} else {
		var s helperipc.ControlStatus
		if json.Unmarshal([]byte(out), &s) != nil || !s.Durable || s.TrafficBlocked {
			t.Fatalf("status: %s", out)
		}
	}
	for _, args := range [][]string{{"network", "block", "-y"}, {"vms", "pause", "-y"}, {"vms", "resume", "-y"}} {
		if rc, _, e := invoke(args...); rc != 0 {
			t.Fatal(e)
		}
	}
	if !d.Controls.TrafficBlocked(uid) {
		t.Fatal("VM resume released separate network block")
	}
	if rc, _, e := invoke("network", "restore", "-y"); rc != 0 || d.Controls.TrafficBlocked(uid) {
		t.Fatal(e)
	}
	for _, args := range [][]string{{}, {"vms", "delete"}, {"vms", "pause", "--json"}, {"status", "-y"}, {"status", "extra"}} {
		if rc, _, _ := invoke(args...); rc != 2 {
			t.Fatalf("bad arguments accepted: %v", args)
		}
	}
}

func TestControlStatusRowsAreAligned(t *testing.T) {
	var b bytes.Buffer
	writeControlStatus(&b, &helperipc.ControlStatus{TrafficBlocked: true, Network: true, HostVMs: true, Unknown: 1,
		VM: []helperipc.ControlVM{{Name: "web", State: "paused"}, {Name: "builder", State: "running", Problem: "QMP unavailable"}}})
	want := "Scope          My Workloads\n" +
		"Networking     Blocked\n" +
		"VMs            Administrator · 1/2 paused\n" +
		"Administrator  Active\n" +
		"Unknown Owner  1 VM\n" +
		"    web      Paused\n" +
		"    builder  Running  QMP unavailable\n"
	if b.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", b.String(), want)
	}
}

func TestHelpFlagPrintsUsageOnStdoutWithStatusZero(t *testing.T) {
	for _, cmd := range []string{"stop", "control", "report", "image", "version", "vault", "agent"} {
		var out, errb bytes.Buffer
		if rc := run([]string{cmd, "-h"}, &out, &errb); rc != 0 || !strings.HasPrefix(out.String(), "Usage:") || errb.Len() != 0 {
			t.Errorf("%s -h: status %d, stdout %q, stderr %q", cmd, rc, out.String(), errb.String())
		}
	}
	var out, errb bytes.Buffer
	if rc := run([]string{"no-such-command", "-h"}, &out, &errb); rc != 2 || out.Len() != 0 || !strings.Contains(errb.String(), "Unknown command") {
		t.Errorf("unknown command with -h: status %d, stdout %q, stderr %q", rc, out.String(), errb.String())
	}
}

func TestErrorsDoNotShowComponentNames(t *testing.T) {
	var b bytes.Buffer
	term.UIErr(&b, "helper: vault: stop the VM before backing up")
	term.UIWarn(&b, "vault backup: age is unavailable")
	if want := "Error: Stop the VM before backing up\nWarning: Age is unavailable\n"; b.String() != want {
		t.Fatalf("got %q, want %q", b.String(), want)
	}
}
