package cli

import (
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

// TestSSHLogsInToASystemMachineAsTheHostUser: a machine that makes an account
// for the host user gets that name on the command line, so a User line in
// ~/.ssh/config meant for other VMs cannot turn the login away; -user and
// other images are left alone.
func TestSSHLogsInToASystemMachineAsTheHostUser(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "scuro-ssh-")
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	old, oldExec, oldWait := app.DaemonSocket, execSSH, sshWait
	app.DaemonSocket = sock
	sshWait = func(_ string, _ string, _ int, _ time.Duration, _ io.Writer, hint string) bool {
		if !strings.Contains(hint, "Press Ctrl-C") || !strings.Contains(hint, "VM keeps running") {
			t.Errorf("SSH cancellation hint: %s", hint)
		}
		return true
	}
	t.Cleanup(func() { app.DaemonSocket, execSSH, sshWait = old, oldExec, oldWait; l.Close(); os.RemoveAll(dir) })
	uid := os.Getuid()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			var req helperipc.Request
			if proto.ReadMax(c, daemon.TypeRequest, &req, helperipc.MaxFrame) == nil {
				resp := helperipc.Response{}
				switch req.Op {
				case helperipc.OpList:
					resp.VMs = []helperipc.VMInfo{
						{Name: "deb", Instance: "one", State: helperipc.StateRunning, Image: "debian", OwnerUID: &uid, HostPorts: []int{22}},
						{Name: "box", Instance: "two", State: helperipc.StateRunning, Image: "pi-box", HostPorts: []int{22}},
					}
				case helperipc.OpSSHLogin:
					if req.Name == "deb" && req.ExpectedInstance == "one" {
						resp.VMs = []helperipc.VMInfo{{Name: "deb", Instance: "one", OwnerUID: &uid}}
					}
				default:
					t.Errorf("unexpected SSH inventory request: %s", req.Op)
				}
				proto.WriteMax(c, daemon.TypeResponse, resp, helperipc.MaxFrame)
			}
			c.Close()
		}
	}()
	// execSSH is replaced below; ssh only has to be found on PATH.
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	var argv []string
	execSSH = func(_ string, a []string) error { argv = a; return io.EOF }
	run := func(args ...string) string {
		argv = nil
		sshCmd(args, io.Discard, io.Discard)
		return strings.Join(argv, " ")
	}
	if got := run("deb"); !strings.Contains(got, " -l "+me.Username+" ") || !strings.Contains(got, "forward -stdio -instance one deb 22") {
		t.Errorf("system machine: %s", got)
	}
	if got := run("-user", "other", "deb"); !strings.Contains(got, " -l other ") || strings.Count(got, " -l ") != 1 {
		t.Errorf("-user: %s", got)
	}
	if got := run("box"); slices.Contains(argv, "-l") {
		t.Errorf("other image got a login: %s", got)
	}
}

func TestSSHChildCanBeInterrupted(t *testing.T) {
	if got := runSSH("/bin/sh", []string{"sh", "-c", "kill -INT $$; exit 42"}); got != 130 {
		t.Fatalf("child could not handle Ctrl-C, exit %d", got)
	}
	if got := runSSH("/bin/sh", []string{"sh", "-c", "exit 255"}); got != 255 {
		t.Fatalf("child failure status changed to %d", got)
	}
}

func TestSSHWaitRetriesStreamThatClosedBeforeBanner(t *testing.T) {
	var forwards atomic.Int32
	vaultCLIBackend(t, func(c net.Conn, req helperipc.Request) {
		if req.Op != helperipc.OpForward || req.Name != "box" || req.Port != 22 {
			t.Errorf("unexpected request: %+v", req)
			return
		}
		if err := proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{}, helperipc.MaxFrame); err != nil {
			t.Errorf("forward reply: %v", err)
			return
		}
		if forwards.Add(1) == 2 {
			io.WriteString(c, "SSH-2.0-test\r\n")
		}
	})
	var progress strings.Builder
	if !waitForSSH("box", "", 22, 5*time.Second, &progress, "Press Ctrl-C to cancel this connection attempt.") || forwards.Load() != 2 {
		t.Fatalf("SSH wait did not retry the empty stream: %d attempts", forwards.Load())
	}
	for _, part := range []string{"SSH on box", "port 22", "5s", "Press Ctrl-C"} {
		if !strings.Contains(progress.String(), part) {
			t.Errorf("missing %q in %q", part, progress.String())
		}
	}
}

func TestSSHWaitRejectsWrongProtocol(t *testing.T) {
	var forwards atomic.Int32
	vaultCLIBackend(t, func(c net.Conn, req helperipc.Request) {
		forwards.Add(1)
		proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{}, helperipc.MaxFrame)
		io.WriteString(c, "HTTP/1.1 200 OK\r\n")
	})
	if waitForSSH("box", "", 22, 5*time.Second, io.Discard, "Press Ctrl-C to cancel this connection attempt.") || forwards.Load() != 1 {
		t.Fatalf("SSH wait retried a port speaking HTTP: %d attempts", forwards.Load())
	}
}
