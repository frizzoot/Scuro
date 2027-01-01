package agent

import (
	"bytes"
	"io"
	"net"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"scuro/internal/policy"
	"scuro/internal/proto"
)

// osSpawn runs a spec with os/exec as the test's own user (the real spawn
// needs PID 1 and root).
func osSpawn(s execSpec) (*execProc, error) {
	cmd := exec.Command(s.argv[0], s.argv[1:]...)
	cmd.Env = s.env
	cmd.Dir = s.dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// Own the descriptors independently of Wait, as production does. Wait
	// closes StdoutPipe/StderrPipe before the handler can finish draining.
	inR, in, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	out, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		in.Close()
		return nil, err
	}
	er, errW, err := os.Pipe()
	if err != nil {
		inR.Close()
		in.Close()
		out.Close()
		outW.Close()
		return nil, err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, errW
	err = cmd.Start()
	inR.Close()
	outW.Close()
	errW.Close()
	if err != nil {
		in.Close()
		out.Close()
		er.Close()
		return nil, err
	}
	return &execProc{
		stdin: in, stdout: out, stderr: er,
		kill: func() { syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) },
		wait: func() int32 {
			err := cmd.Wait()
			if ee, ok := err.(*exec.ExitError); ok {
				if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
					return 128 + int32(ws.Signal())
				}
				return int32(ee.ExitCode())
			}
			return 0
		},
	}, nil
}

func startExec(t *testing.T, req *proto.ExecRequest) net.Conn {
	t.Helper()
	spawnExec = osSpawn
	t.Cleanup(func() { spawnExec = spawnProcess; execCtx.Store(nil) })
	execCtx.Store(&execContext{uid: 1000, gid: 1000, dir: t.TempDir()})
	host, guest := net.Pipe()
	done := make(chan struct{})
	t.Cleanup(func() {
		host.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("exec handler did not finish")
		}
	})
	go func() { defer close(done); handleExec(guest, proto.InboundHeader{From: policy.PeerHost, Exec: req}) }()
	return host
}

func readReply(t *testing.T, c net.Conn) proto.ConnectReply {
	t.Helper()
	var rep proto.ConnectReply
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err := proto.Read(c, proto.TypeExecReply, &rep); err != nil {
		t.Fatal(err)
	}
	return rep
}

// drain reads frames until the exit frame.
func drain(t *testing.T, c net.Conn) (stdout, stderr string, code int32) {
	t.Helper()
	var so, se bytes.Buffer
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	for {
		ch, data, err := proto.ReadExecFrame(c)
		if err != nil {
			t.Fatalf("read frame: %v (stdout %q stderr %q)", err, so.String(), se.String())
		}
		switch ch {
		case proto.ExecStdout:
			so.Write(data)
		case proto.ExecStderr:
			se.Write(data)
		case proto.ExecExit:
			code, err = proto.ParseExecStatus(data)
			if err != nil {
				t.Fatal(err)
			}
			return so.String(), se.String(), code
		}
	}
}

func needSh(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
}

func TestExecRunsAndReportsOutputAndStatus(t *testing.T) {
	needSh(t)
	c := startExec(t, &proto.ExecRequest{Argv: []string{"sh", "-c", "echo out; echo err >&2; exit 3"}})
	if rep := readReply(t, c); rep.Code != proto.CodeOK {
		t.Fatalf("reply %+v", rep)
	}
	so, se, code := drain(t, c)
	if so != "out\n" || se != "err\n" || code != 3 {
		t.Fatalf("got %q %q %d", so, se, code)
	}
}

func TestExecProcessWaitDoesNotDiscardUnreadOutput(t *testing.T) {
	needSh(t)
	p, err := osSpawn(execSpec{argv: []string{"/bin/sh", "-c", "printf out; printf err >&2; exit 3"}, env: os.Environ(), dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer p.stdin.Close()
	defer p.stdout.Close()
	defer p.stderr.Close()
	if code := p.wait(); code != 3 {
		t.Fatalf("exit %d", code)
	}
	for _, stream := range []struct {
		reader io.Reader
		want   string
	}{{p.stdout, "out"}, {p.stderr, "err"}} {
		got, err := io.ReadAll(stream.reader)
		if err != nil || string(got) != stream.want {
			t.Fatalf("unread output lost after Wait: %q %v", got, err)
		}
	}
}

func TestExecStdinAndEOF(t *testing.T) {
	needSh(t)
	c := startExec(t, &proto.ExecRequest{Argv: []string{"sh", "-c", "tr a-z A-Z"}})
	readReply(t, c)
	go func() {
		proto.WriteExecFrame(c, proto.ExecStdin, []byte("hello"))
		proto.WriteExecFrame(c, proto.ExecStdinEOF, nil)
	}()
	so, _, code := drain(t, c)
	if so != "HELLO" || code != 0 {
		t.Fatalf("got %q %d", so, code)
	}
}

func TestExecKilledWhenHostDisconnects(t *testing.T) {
	needSh(t)
	done := make(chan struct{})
	spawnExec = func(s execSpec) (*execProc, error) {
		p, err := osSpawn(s)
		if err == nil {
			w := p.wait
			p.wait = func() int32 { defer close(done); return w() }
		}
		return p, err
	}
	t.Cleanup(func() { spawnExec = spawnProcess; execCtx.Store(nil) })
	execCtx.Store(&execContext{uid: 1000, gid: 1000, dir: t.TempDir()})
	host, guest := net.Pipe()
	go handleExec(guest, proto.InboundHeader{From: policy.PeerHost, Exec: &proto.ExecRequest{Argv: []string{"sleep", "60"}}})
	readReply(t, host)
	host.Close()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the command kept running after the host disconnected")
	}
}

func TestExecRefusals(t *testing.T) {
	needSh(t)
	spawnExec = osSpawn
	t.Cleanup(func() { spawnExec = spawnProcess; execCtx.Store(nil) })
	try := func(hdr proto.InboundHeader) (proto.ConnectReply, bool) {
		host, guest := net.Pipe()
		defer host.Close()
		go handleExec(guest, hdr)
		var rep proto.ConnectReply
		host.SetReadDeadline(time.Now().Add(2 * time.Second))
		err := proto.Read(host, proto.TypeExecReply, &rep)
		return rep, err == nil
	}
	req := &proto.ExecRequest{Argv: []string{"true"}}
	if rep, ok := try(proto.InboundHeader{From: policy.PeerHost, Exec: req}); !ok || rep.Code == proto.CodeOK {
		t.Fatalf("no workload identity: %+v %v", rep, ok)
	}
	probe := &proto.ExecRequest{Kind: proto.ExecCheck}
	if rep, ok := try(proto.InboundHeader{From: policy.PeerHost, Exec: probe}); !ok || rep.Code != proto.CodeConnectFailed {
		t.Fatalf("exec check before workload start: %+v %v", rep, ok)
	}
	execCtx.Store(&execContext{uid: 1000, gid: 1000, dir: t.TempDir()})
	if rep, ok := try(proto.InboundHeader{From: policy.PeerHost, Exec: probe}); !ok || rep.Code != proto.CodeOK {
		t.Fatalf("exec check with workload context: %+v %v", rep, ok)
	}
	if _, ok := try(proto.InboundHeader{From: "other-vm", Exec: req}); ok {
		t.Fatal("answered a request that did not come from the host")
	}
	if _, ok := try(proto.InboundHeader{From: policy.PeerHost, Port: 80, Exec: req}); ok {
		t.Fatal("answered a request with a port")
	}
	if rep, ok := try(proto.InboundHeader{From: policy.PeerHost, Exec: &proto.ExecRequest{Argv: []string{"no-such-command-xyz"}}}); !ok || rep.Code != proto.CodeBadRequest {
		t.Fatalf("missing command: %+v %v", rep, ok)
	}
	if rep, ok := try(proto.InboundHeader{From: policy.PeerHost, Exec: &proto.ExecRequest{Argv: []string{"./rel"}}}); !ok || rep.Code != proto.CodeBadRequest {
		t.Fatalf("relative path: %+v %v", rep, ok)
	}
	if rep, ok := try(proto.InboundHeader{From: policy.PeerHost, Exec: &proto.ExecRequest{}}); !ok || rep.Code != proto.CodeBadRequest {
		t.Fatalf("empty request: %+v %v", rep, ok)
	}
}

func TestExecFrameRoundTripAndLimits(t *testing.T) {
	var b bytes.Buffer
	if err := proto.WriteExecFrame(&b, proto.ExecStdout, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if ch, d, err := proto.ReadExecFrame(&b); err != nil || ch != proto.ExecStdout || string(d) != "x" {
		t.Fatalf("%v %v %v", ch, d, err)
	}
	if err := proto.WriteExecFrame(io.Discard, 1, make([]byte, proto.MaxExecChunk+1)); err == nil {
		t.Fatal("oversized frame written")
	}
	bad := []byte{9, 0, 0, 0, 0}
	if _, _, err := proto.ReadExecFrame(bytes.NewReader(bad)); err == nil {
		t.Fatal("unknown channel accepted")
	}
	if _, _, err := proto.ReadExecFrame(bytes.NewReader(nil)); err != io.EOF {
		t.Fatalf("end between two frames: %v", err)
	}
	if _, _, err := proto.ReadExecFrame(bytes.NewReader([]byte{1, 0, 0, 0, 2})); err != io.ErrUnexpectedEOF {
		t.Fatalf("end inside a frame: %v", err)
	}
	huge := []byte{1, 0xff, 0xff, 0xff, 0xff}
	if _, _, err := proto.ReadExecFrame(bytes.NewReader(huge)); err == nil {
		t.Fatal("huge length accepted")
	}
}

func TestExecRequestValidate(t *testing.T) {
	size := &proto.ExecSize{Cols: 80, Rows: 24}
	bad := []proto.ExecRequest{
		{},
		{Kind: "weird"},
		{Kind: proto.ExecPut},
		{Argv: []string{"a\x00b"}},
		{Argv: []string{"ls"}, Dir: "relative"},
		{Argv: []string{"ls"}, Env: []string{"NOEQUALS"}},
		{Argv: []string{"ls"}, Env: []string{"=x"}},
		{Argv: []string{"ls"}, Dir: "/a\x00b"},
		{Argv: []string{"ls"}, Path: "/a"},
		{Argv: []string{"ls"}, Recursive: true},
		{Kind: proto.ExecGet, Path: "/a\x00b"},
		{Kind: proto.ExecGet, Path: "/a", Argv: []string{"ls"}},
		{Kind: proto.ExecGet, Path: "/a", Env: []string{"A=b"}},
		{Kind: proto.ExecPut, Path: "/a", Dir: "/b"},
		{Kind: proto.ExecPut, Path: "/a", Recursive: true},
		{Kind: proto.ExecTTY, Argv: []string{"sh"}},
		{Kind: proto.ExecTTY, Argv: []string{"sh"}, Size: &proto.ExecSize{Cols: 80}},
		{Kind: proto.ExecTTY, Argv: []string{"sh"}, Size: &proto.ExecSize{Cols: proto.MaxExecSize + 1, Rows: 24}},
		{Kind: proto.ExecTTY, Size: size},
		{Argv: []string{"sh"}, Size: size},
		{Kind: proto.ExecPut, Path: "/a", Size: size},
	}
	for i, r := range bad {
		if r.Validate() == nil {
			t.Errorf("case %d accepted: %+v", i, r)
		}
	}
	for _, ok := range []proto.ExecRequest{
		{Argv: []string{"ls", "-l"}, Dir: "/scratch", Env: []string{"A=b"}},
		{Kind: proto.ExecPut, Path: "/a"},
		{Kind: proto.ExecGet, Path: "a", Recursive: true},
		{Kind: proto.ExecTTY, Argv: []string{"sh"}, Size: size},
		{Kind: proto.ExecCheck, Size: size},
	} {
		if err := ok.Validate(); err != nil {
			t.Errorf("%+v: %v", ok, err)
		}
	}
}
