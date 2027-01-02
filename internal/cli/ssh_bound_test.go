package cli

import (
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

// The stream that ssh opens through its ProxyCommand names the boot that
// was selected, so a restart between the check and the login cannot hand
// the session to another boot.
func TestSSHProxyNamesTheBoot(t *testing.T) {
	scriptedDaemon(t, func(helperipc.Request) helperipc.Response { return helperipc.Response{} })
	a, err := parseSSH([]string{"-instance", "ABC234", "pi-box"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(sshArgv("/usr/bin/scuro", a, 22, ""), " ")
	if !strings.Contains(got, "ProxyCommand='/usr/bin/scuro' forward -stdio -instance ABC234 pi-box 22 ") {
		t.Fatalf("proxy: %s", got)
	}
	for _, args := range [][]string{
		{"-instance", "a b", "pi-box"},
		{"-instance", "x;rm", "pi-box"},
		{"-instance", "ABC", "-config"},
		{"-instance", "ABC", "-forget", "pi-box"},
	} {
		if _, err := parseSSH(args, io.Discard); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
	if rc := forwardCmd([]string{"-stdio", "-instance", "a'b", "pi-box", "22"}, io.Discard, io.Discard); rc != 2 {
		t.Errorf("bad instance on the proxy: rc %d", rc)
	}
}

// A session asked for one boot is refused when another boot runs under
// the name, before ssh starts.
func TestSSHRefusesAnotherBoot(t *testing.T) {
	scriptedDaemon(t, func(req helperipc.Request) helperipc.Response {
		if req.Op == helperipc.OpList {
			return helperipc.Response{VMs: []helperipc.VMInfo{{Name: "box", Instance: "NEW", State: helperipc.StateRunning, HostPorts: []int{22}}}}
		}
		t.Errorf("unexpected request %s", req.Op)
		return helperipc.Response{}
	})
	oldExec, oldWait := execSSH, sshWait
	t.Cleanup(func() { execSSH, sshWait = oldExec, oldWait })
	execSSH = func(string, []string) error { t.Error("ssh started"); return io.EOF }
	sshWait = func(string, string, int, time.Duration, io.Writer, string) bool { t.Error("waited"); return true }
	var stderr strings.Builder
	if rc := sshCmd([]string{"-instance", "OLD", "box"}, io.Discard, &stderr); rc != 1 || !strings.Contains(stderr.String(), "restarted or was replaced") {
		t.Fatalf("rc %d: %s", rc, stderr.String())
	}
}

// A service from before the block of one VM does not know a login. Then it is a
// forward to the same boot.
func TestLoginFallsBackToABoundForward(t *testing.T) {
	var ops []string
	vaultCLIBackend(t, func(c net.Conn, req helperipc.Request) {
		ops = append(ops, req.Op)
		var resp helperipc.Response
		if req.Op != helperipc.OpForwardBound || req.ExpectedInstance != "ABC" {
			resp.Error = fmt.Sprintf("daemon: unknown op %q", req.Op)
			if len(ops) > 2 {
				resp.Error = "forward to box: " + proto.CodeDenied
			}
		}
		proto.WriteMax(c, daemon.TypeResponse, resp, helperipc.MaxFrame)
	})
	c, err := dialForwardTo(app.DaemonSocket, "box", "ABC", 22, true)
	if err != nil || !slices.Equal(ops, []string{helperipc.OpForwardLogin, helperipc.OpForwardBound}) {
		t.Fatalf("%v %v", ops, err)
	}
	c.Close()
	// Any other refusal stands.
	if _, err := dialForwardTo(app.DaemonSocket, "box", "ABC", 22, true); err == nil || len(ops) != 3 {
		t.Errorf("%v %v", ops, err)
	}
}

// Every readiness probe goes to the selected boot. When the daemon says the
// boot changed, the wait ends at once with the reason.
func TestSSHWaitStopsWhenTheBootChanges(t *testing.T) {
	probes := 0
	vaultCLIBackend(t, func(c net.Conn, req helperipc.Request) {
		if req.Op != helperipc.OpForwardLogin || req.ExpectedInstance != "OLD" {
			t.Errorf("unbound probe: %+v", req)
		}
		probes++
		proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{Error: "forward to box: " + proto.CodeInstanceChanged}, helperipc.MaxFrame)
	})
	var stderr strings.Builder
	if waitForSSH("box", "OLD", 22, 5*time.Second, &stderr, "Press Ctrl-C to cancel this connection attempt.") || probes != 1 {
		t.Fatalf("probes %d", probes)
	}
	if !strings.Contains(stderr.String(), "Cannot connect to box. The VM restarted or was replaced after it was selected") {
		t.Fatalf("message: %s", stderr.String())
	}
}
