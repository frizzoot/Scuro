package helper

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scuro/internal/helperipc"
)

func TestDoRejectsDaemonOnlyFields(t *testing.T) {
	s := testServer(t)
	for name, req := range map[string]helperipc.Request{
		"stop force":     {Op: helperipc.OpStop, Name: "x", Force: true},
		"stop timeout":   {Op: helperipc.OpStop, Name: "x", Timeout: 5},
		"list all":       {Op: helperipc.OpList, All: true},
		"start forget":   {Op: helperipc.OpStart, Policy: cpuPolicy, Image: "base", Forget: true},
		"pause new name": {Op: helperipc.OpPause, Name: "x", NewName: "y"},
		"pause extra":    {Op: helperipc.OpPause, Name: "x", Image: "base"},
		"pause unknown":  {Op: helperipc.OpPause, Name: "ghost"},
		"resume unknown": {Op: helperipc.OpResume, Name: "ghost"},
		"start-saved":    {Op: helperipc.OpStartSaved, Name: "x"},
		"clone":          {Op: helperipc.OpClone, Name: "x"},
	} {
		if resp := s.Do(req); resp.Error == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

// fakeQMP answers like QEMU: a greeting, then a reply per command, with an
// asynchronous event before the reply to "stop".
func fakeQMP(t *testing.T) (string, chan string) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "qmp.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	got := make(chan string, 8)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Write([]byte(`{"QMP": {"version": {}}}` + "\n"))
			r := bufio.NewReader(c)
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					break
				}
				got <- strings.TrimSpace(line)
				if strings.Contains(line, `"stop"`) {
					c.Write([]byte(`{"event": "STOP", "timestamp": {}}` + "\n"))
				}
				c.Write([]byte(`{"return": {}}` + "\n"))
			}
			c.Close()
		}
	}()
	return sock, got
}

func TestPauseResume(t *testing.T) {
	s := testServer(t)
	sock, got := fakeQMP(t)
	s.vms["a"] = &running{qmp: sock, uid: os.Getuid(), ready: true, info: helperipc.VMInfo{Name: "a", State: helperipc.StateRunning}, done: make(chan struct{})}

	if resp := s.Do(helperipc.Request{Op: helperipc.OpPause, Name: "a"}); resp.Error != "" {
		t.Fatal(resp.Error)
	}
	<-got // qmp_capabilities
	if c := <-got; c != `{"execute":"stop"}` {
		t.Fatalf("pause sent %s", c)
	}
	if st := s.list()[0].State; st != helperipc.StatePaused {
		t.Fatalf("state after pause: %q", st)
	}
	if resp := s.Do(helperipc.Request{Op: helperipc.OpResume, Name: "a"}); resp.Error != "" {
		t.Fatal(resp.Error)
	}
	<-got
	if c := <-got; c != `{"execute":"cont"}` {
		t.Fatalf("resume sent %s", c)
	}
	if st := s.list()[0].State; st != helperipc.StateRunning {
		t.Fatalf("state after resume: %q", st)
	}
}

func TestQMPRunAllowsOnlyFixedCommands(t *testing.T) {
	sock, _ := fakeQMP(t)
	for _, cmd := range []string{"system_reset", `stop"},{"execute":"quit`, ""} {
		if err := qmpRun(sock, os.Getuid(), cmd, time.Second); err == nil {
			t.Errorf("%q allowed", cmd)
		}
	}
}

func TestConditionalPauseRefusesReplacement(t *testing.T) {
	s := testServer(t)
	sock, got := fakeQMP(t)
	s.vms["a"] = &running{qmp: sock, uid: os.Getuid(), ready: true, info: helperipc.VMInfo{Name: "a", Instance: "current", State: helperipc.StatePaused}, done: make(chan struct{})}
	if r := s.Do(helperipc.Request{Op: helperipc.OpResume, Name: "a", ExpectedInstance: "old"}); r.Error == "" {
		t.Fatal("resumed wrong instance")
	}
	select {
	case cmd := <-got:
		t.Fatalf("sent QMP for wrong instance: %s", cmd)
	default:
	}
	if r := s.Do(helperipc.Request{Op: helperipc.OpResume, Name: "a", ExpectedInstance: "current"}); r.Error != "" {
		t.Fatal(r.Error)
	}
	if s.vms["a"].info.State != helperipc.StateRunning {
		t.Fatal("conditional resume failed")
	}
	if r := s.Do(helperipc.Request{Op: helperipc.OpList, ExpectedInstance: "current"}); r.Error == "" {
		t.Fatal("accepted misplaced instance field")
	}
}

// A reserved VM is in the table before its cgroup and sockets exist, and its
// guest may be paused until the image's release is on record.
func TestStartingVMTakesNoCommands(t *testing.T) {
	s := testServer(t)
	p, err := parse(cpuPolicy)
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.reserve(p)
	if err != nil {
		t.Fatal(err)
	}
	sock, got := fakeQMP(t)
	r.uid, r.qmp, r.consoleSock = os.Getuid(), sock, sock
	for _, op := range []string{helperipc.OpStop, helperipc.OpPowerdown, helperipc.OpPause, helperipc.OpResume} {
		if resp := s.Do(helperipc.Request{Op: op, Name: "demo"}); !strings.Contains(resp.Error, "still starting") {
			t.Errorf("%s: %q", op, resp.Error)
		}
	}
	cli, resp := consoleReply(t, s, helperipc.Request{Op: helperipc.OpConsole, Name: "demo"})
	cli.Close()
	if !strings.Contains(resp.Error, "still starting") {
		t.Errorf("console: %q", resp.Error)
	}
	select {
	case cmd := <-got:
		t.Errorf("the starting VM got %s", cmd)
	default:
	}
}

// A start that ends after its caller has gone must not leave a VM that the
// daemon knows nothing about.
func TestStartWithoutAReaderIsUndone(t *testing.T) {
	s := testServer(t)
	sock, got := fakeQMP(t)
	r := &running{ready: true, uid: os.Getuid(), qmp: sock, done: make(chan struct{}), info: helperipc.VMInfo{Name: "a", Instance: "boot-1", PID: 1}}
	s.vms["a"] = r
	go func() { <-got; close(r.done) }()
	started := helperipc.Response{VMs: []helperipc.VMInfo{r.info}}
	s.undoUnseenStart(helperipc.Request{Op: helperipc.OpPause, Name: "a"}, started)
	s.undoUnseenStart(helperipc.Request{Op: helperipc.OpStart}, helperipc.Response{Error: "no", VMs: started.VMs})
	select {
	case <-r.done:
		t.Fatal("stopped a VM for another request")
	default:
	}
	s.undoUnseenStart(helperipc.Request{Op: helperipc.OpStart}, started)
	select {
	case <-r.done:
	default:
		t.Fatal("the VM still runs")
	}
}
