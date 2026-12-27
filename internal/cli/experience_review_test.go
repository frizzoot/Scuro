package cli

import (
	"bytes"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

func TestExperienceReviewCheckScope(t *testing.T) {
	newFakeVMs(t)
	var out, errb bytes.Buffer
	rc := sshCmd([]string{"-check", "-instance", "i7"}, &out, &errb)
	if rc != 2 {
		t.Fatalf("instance check without a VM should be rejected, got %d: %s%s", rc, out.String(), errb.String())
	}
}

func TestExperienceReviewStoppedDuringWait(t *testing.T) {
	f := newFakeVMs(t)
	t.Setenv("HOME", t.TempDir())
	connectFakes(t, true, false, 0)
	waited := false
	sshWait = func(name, instance string, _ int, _ time.Duration, w io.Writer, _ string) bool {
		waited = true
		f.running = nil
		io.WriteString(w, name+" is no longer running. SSH was unavailable\n")
		return false
	}
	var errb bytes.Buffer
	rc := createCmd([]string{"-connect", "-image", "work", "-from", trialPolicy(t, sshWorkPolicy), "Work"}, io.Discard, &errb)
	if rc != 1 || !waited {
		t.Fatalf("did not reach expected failure: %d %s", rc, errb.String())
	}
	if strings.Contains(errb.String(), " is running.") || strings.Contains(errb.String(), "scuro ssh @work") {
		t.Fatalf("stale recovery advice after a stop: %s", errb.String())
	}
}

func TestExperienceReviewCheckReplacement(t *testing.T) {
	vms := []helperipc.VMInfo{{Name: "box", Instance: "NEW", State: helperipc.StateRunning, HostPorts: []int{22}}}
	vmCLIBackend(t, vms, func(c net.Conn, req helperipc.Request) {
		r := helperipc.Response{VMs: vms}
		if req.Op != helperipc.OpList {
			if req.ExpectedInstance != "OLD" {
				t.Errorf("requested OLD, got %s to %q", req.Op, req.ExpectedInstance)
			}
			r = helperipc.Response{Error: "forward to box: " + proto.CodeInstanceChanged}
		}
		proto.WriteMax(c, daemon.TypeResponse, r, helperipc.MaxFrame)
	})
	if rc := sshCmd([]string{"-check", "-instance", "OLD", "@box"}, io.Discard, io.Discard); rc == 0 {
		t.Error("reported success for a replaced instance")
	}
}

func TestCheckSaysSSHIsNotReady(t *testing.T) {
	vms := []helperipc.VMInfo{{Name: "box", Instance: "i1", State: helperipc.StateRunning, HostPorts: []int{22, 2200}}}
	vmCLIBackend(t, vms, func(c net.Conn, req helperipc.Request) {
		r := helperipc.Response{VMs: vms}
		if req.Op != helperipc.OpList {
			r = helperipc.Response{Error: "forward to box: " + proto.CodeConnectFailed}
		}
		proto.WriteMax(c, daemon.TypeResponse, r, helperipc.MaxFrame)
	})
	for _, args := range [][]string{{"-check", "@box"}, {"-check"}, {"-check", "-port", "2200", "-instance", "i1", "@box"}} {
		var errb bytes.Buffer
		rc := sshCmd(args, io.Discard, &errb)
		// The command to wait with goes to the same boot and port.
		if len(args) > 1 && !strings.HasSuffix(errb.String(), "use scuro ssh "+strings.Join(args[1:], " ")+"\n") {
			t.Errorf("%v: %q", args, errb.String())
		}
		if got := errb.String(); rc != 1 || !strings.HasPrefix(got, "Warning: SSH on box is not ready: ") || strings.Contains(got, "Error:") {
			t.Errorf("%v: exit %d, %q", args, rc, got)
		}
	}
}
