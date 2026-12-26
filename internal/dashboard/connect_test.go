package dashboard

import (
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/helperipc"
)

func init() {
	// Tests run where no ssh client may be installed. The tests that need
	// it missing say so.
	sshClient = func() bool { return true }
}

// withoutSSHClient makes the ssh client missing for one test.
func withoutSSHClient(t *testing.T) {
	t.Helper()
	sshClient = func() bool { return false }
	t.Cleanup(func() { sshClient = func() bool { return true } })
}

// Create and Connect starts the new VM once, then opens a session to the
// boot that started and to no other.
func TestCreateAndConnectLogsInToTheBootThatStarted(t *testing.T) {
	writeDebianKey(t, t.TempDir())
	m := newVMModel(t, "box")
	if !strings.Contains(plainRender(m), "[ Create and Connect ]") {
		t.Fatalf("no Create and Connect:\n%s", plainRender(m))
	}
	a := press(m, "c")
	if a == nil || a.Req.Op != opNewVMStart || !a.Connect || !a.Local || m.mode != modeList {
		t.Fatalf("c: %+v mode %v %q", a, m.mode, m.status)
	}
	if strings.Contains(a.Done, "Log in over SSH") {
		t.Errorf("the start tells to log in, but the dashboard does: %q", a.Done)
	}
	// The start's answer names the boot; the list may still show none.
	started := *a
	started.Req.Op = helperipc.OpStart
	next := m.result(dashResult{act: started, resp: &helperipc.Response{VMs: []helperipc.VMInfo{
		{Name: "box", Label: "box", State: helperipc.StateRunning, Instance: "i7", HostPorts: []int{22}}}}})
	if next == nil || next.Req.Op != opConnect || next.Req.Name != "box" || len(next.Argv) != 1 || next.Argv[0] != "i7" {
		t.Fatalf("after the start: %+v %q", next, m.status)
	}
	if next.Tgt.Name != "" {
		t.Error("the session must not depend on the list, which may not show the new boot yet")
	}
	// The session ends: the list is read again and nothing starts.
	after := m.result(dashResult{act: *next, resp: &helperipc.Response{Log: "0"}})
	if after == nil || after.Req.Op != helperipc.OpList || m.status != "SSH ended for box" || m.statusE {
		t.Fatalf("after the session: %+v %q", after, m.status)
	}
}

// A start whose answer names no boot logs in to nothing.
func TestCreateAndConnectNeedsTheStartedBoot(t *testing.T) {
	writeDebianKey(t, t.TempDir())
	m := newVMModel(t, "box")
	a := press(m, "c")
	if a == nil {
		t.Fatalf("c: %q", m.status)
	}
	started := *a
	started.Req.Op = helperipc.OpStart
	for _, vms := range [][]helperipc.VMInfo{nil, {{Name: "box", State: helperipc.StateRunning}}} {
		m.busy = ""
		if next := m.result(dashResult{act: started, resp: &helperipc.Response{VMs: vms}}); next != nil || !m.statusE ||
			!strings.Contains(m.status, "could not be identified") {
			t.Fatalf("VMs %+v: %+v %q", vms, next, m.status)
		}
	}
	// A start that failed connects to nothing either.
	m.busy = ""
	if next := m.result(dashResult{act: started, resp: &helperipc.Response{Error: "start refused"}}); next != nil && next.Req.Op == opConnect {
		t.Fatalf("a failed start connected: %+v", next)
	}
}

// Without an ssh client, or without SSH from this host, the form leaves
// Create and Connect out and c says why.
func TestCreateAndConnectNeedsSSH(t *testing.T) {
	writeDebianKey(t, t.TempDir())
	withoutSSHClient(t)
	m := newVMModel(t, "box")
	out := plainRender(m)
	if strings.Contains(out, "[ Create and Connect ]") || !strings.Contains(out, "The SSH client is not installed on this host") {
		t.Fatalf("form without ssh:\n%s", out)
	}
	if a := press(m, "c"); a != nil || !m.statusE || !strings.Contains(m.status, "Create and Connect is not available") {
		t.Fatalf("c without ssh: %+v %q", a, m.status)
	}
	if strings.Contains(m.keyHint(120), "c Create and Connect") {
		t.Error("the key line offers c")
	}
}

// connectModel is Machines with a running, a stopped and a paused VM that
// take SSH from this host, and a running one that does not.
func connectModel() *dashModel {
	m := testModel()
	m.setVMs([]helperipc.VMInfo{
		{Name: "dev", State: helperipc.StateRunning, Instance: "i1", PID: 10, HostPorts: []int{22}, Owner: "agent"},
		{Name: "idle", State: helperipc.StateStopped, Definition: "d2", HostPorts: []int{22}, Owner: "agent"},
		{Name: "held", State: helperipc.StatePaused, Instance: "i3", PID: 30, HostPorts: []int{22}, Owner: "agent"},
		{Name: "quiet", State: helperipc.StateRunning, Instance: "i4", PID: 40, Owner: "agent"},
	})
	m.listSec = listAll
	m.mode = modeList
	return m
}

// o on Machines opens a terminal on a running VM, and starts a stopped
// one first. The session names the boot.
func TestOpenTerminal(t *testing.T) {
	m := connectModel()
	m.selectVM("dev")
	if !strings.Contains(m.keyHint(200), "o Open Terminal") {
		t.Errorf("key line: %q", m.keyHint(200))
	}
	a := press(m, "o")
	if a == nil || a.Req.Op != opConnect || a.Req.Name != "dev" || a.Argv[0] != "i1" || a.Tgt.Name != "dev" {
		t.Fatalf("o on a running VM: %+v %q", a, m.status)
	}
	// The VM was replaced since the row was drawn: nothing happens.
	m.busy = ""
	m.selectVM("dev")
	v := m.vms[m.sel]
	m.setVMs([]helperipc.VMInfo{{Name: "dev", State: helperipc.StateRunning, Instance: "i9", PID: 99, HostPorts: []int{22}}})
	if a := m.openTerminal(v); a != nil {
		t.Fatalf("a replaced VM: %+v", a)
	}

	m = connectModel()
	m.selectVM("idle")
	if !strings.Contains(m.keyHint(200), "o Start and Connect") {
		t.Errorf("key line: %q", m.keyHint(200))
	}
	a = press(m, "o")
	if a == nil || a.Req.Op != helperipc.OpStartSaved || !a.Connect || a.Req.ExpectedDefinition != "d2" {
		t.Fatalf("o on a stopped VM: %+v %q", a, m.status)
	}
	next := m.result(dashResult{act: *a, resp: &helperipc.Response{VMs: []helperipc.VMInfo{
		{Name: "idle", State: helperipc.StateRunning, Instance: "i5", HostPorts: []int{22}}}}})
	if next == nil || next.Req.Op != opConnect || next.Argv[0] != "i5" {
		t.Fatalf("after Start and Connect: %+v %q", next, m.status)
	}

	for _, name := range []string{"held", "quiet"} {
		m = connectModel()
		m.selectVM(name)
		if a := press(m, "o"); a != nil || !m.statusE {
			t.Errorf("o on %s: %+v %q", name, a, m.status)
		}
	}
	m = connectModel()
	m.readOnly = true
	m.selectVM("dev")
	if a := press(m, "o"); a != nil || !strings.Contains(m.status, "Read-only") {
		t.Errorf("read-only: %+v %q", a, m.status)
	}
}

// The end of a session says how it ended. None of them stops the VM.
func TestConnectedSaysHowTheSessionEnded(t *testing.T) {
	for rc, want := range map[string]string{
		"0":   "SSH ended for dev",
		"130": "Cancelled the connection to dev. Nothing was stopped",
		"255": "SSH could not connect to dev or log in. Nothing was stopped",
		"3":   "SSH ended for dev with status 3",
	} {
		m := connectModel()
		a := app.DashAction{Req: helperipc.Request{Op: opConnect, Name: "dev"}, Argv: []string{"i1"}, Local: true}
		next := m.result(dashResult{act: a, resp: &helperipc.Response{Log: rc}})
		if !strings.HasPrefix(m.status, want) || (rc == "0") == m.statusE {
			t.Errorf("status %s: %q (warning %v)", rc, m.status, m.statusE)
		}
		if next == nil || next.Req.Op != helperipc.OpList || m.vms[m.sel].Name != "dev" {
			t.Errorf("status %s: %+v", rc, next)
		}
	}
}
