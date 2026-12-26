package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/filecopy"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

// fakeAgentDaemon answers exec requests the way the daemon and a guest agent
// would together: it runs put and get with the real filecopy code, and echoes
// stdin for a command.
func fakeAgentDaemon(t *testing.T, hostExec bool) {
	t.Helper()
	fakeExecReply(t, hostExec, helperipc.Response{})
}

func fakeExecReply(t *testing.T, hostExec bool, check helperipc.Response) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "scuro-exec-")
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	old := app.DaemonSocket
	app.DaemonSocket = sock
	t.Cleanup(func() { app.DaemonSocket = old; l.Close(); os.RemoveAll(dir) })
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
				if req.Op == helperipc.OpList {
					proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{VMs: []helperipc.VMInfo{{Name: "box", Instance: "a"}}}, helperipc.MaxFrame)
					return
				}
				if req.Op != helperipc.OpExec || req.ExpectedInstance != "" && req.ExpectedInstance != "a" {
					return
				}
				if !hostExec {
					proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{Error: "exec in " + req.Name + ": " + proto.MsgHostExecOff}, helperipc.MaxFrame)
					return
				}
				if req.Exec.Kind == proto.ExecCheck {
					proto.WriteMax(c, daemon.TypeResponse, check, helperipc.MaxFrame)
					return
				}
				proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{}, helperipc.MaxFrame)
				var stdin bytes.Buffer
				for {
					ch, data, err := proto.ReadExecFrame(c)
					if err != nil {
						return
					}
					if ch == proto.ExecStdin {
						stdin.Write(data)
					}
					if ch == proto.ExecStdinEOF {
						break
					}
				}
				send := func(ch byte, b []byte) {
					for len(b) > 0 {
						n := min(len(b), proto.MaxExecChunk)
						proto.WriteExecFrame(c, ch, b[:n])
						b = b[n:]
					}
				}
				code := int32(0)
				switch req.Exec.Kind {
				case proto.ExecPut:
					if err := filecopy.Unpack(&stdin, req.Exec.Path, nil); err != nil {
						send(proto.ExecStderr, []byte(err.Error()))
						code = 1
					}
				case proto.ExecGet:
					var out bytes.Buffer
					if err := filecopy.Pack(&out, []string{req.Exec.Path}, req.Exec.Recursive); err != nil {
						send(proto.ExecStderr, []byte(err.Error()))
						code = 1
					} else {
						send(proto.ExecStdout, out.Bytes())
					}
				default:
					send(proto.ExecStdout, bytes.ToUpper(stdin.Bytes()))
					send(proto.ExecStderr, []byte("note"))
					code = 3
				}
				proto.WriteExecFrame(c, proto.ExecExit, proto.ExecStatus(code))
			}()
		}
	}()
}

func TestExecCommandStatusAndJSON(t *testing.T) {
	fakeAgentDaemon(t, true)
	var out, errb bytes.Buffer
	rc := execCmd([]string{"box", "--", "tr", "a-z", "A-Z"}, strings.NewReader("hello"), &out, &errb)
	if rc != 3 || out.String() != "HELLO" || errb.String() != "note" {
		t.Fatalf("rc %d out %q err %q", rc, out.String(), errb.String())
	}
	out.Reset()
	errb.Reset()
	rc = execCmd([]string{"-json", "box", "cat"}, strings.NewReader("abc"), &out, &errb)
	if rc != 0 {
		t.Fatalf("rc %d err %q", rc, errb.String())
	}
	var got struct {
		SchemaVersion int    `json:"schema_version"`
		ExitCode      int    `json:"exit_code"`
		Stdout        string `json:"stdout"`
		Stderr        string `json:"stderr"`
		Name          string `json:"name"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	if got.SchemaVersion != 1 || got.ExitCode != 3 || got.Stdout != "ABC" || got.Stderr != "note" || got.Name != "box" {
		t.Fatalf("%+v", got)
	}
}

func TestExecRefusedWhenPolicyHasNoHostExec(t *testing.T) {
	fakeAgentDaemon(t, false)
	var out, errb bytes.Buffer
	rc := execCmd([]string{"box", "ls"}, strings.NewReader(""), &out, &errb)
	if rc != 1 || !strings.Contains(errb.String(), "host_exec") {
		t.Fatalf("rc %d err %q", rc, errb.String())
	}
}

func TestExecNoStdinSendsEOF(t *testing.T) {
	fakeAgentDaemon(t, true)
	var out, errb bytes.Buffer
	input := strings.NewReader("local input")
	rc := execCmd([]string{"-no-stdin", "-t", "5", "box", "cat"}, input, &out, &errb)
	if rc != 3 || out.Len() != 0 || input.Len() != len("local input") {
		t.Fatalf("rc %d, out %q, remaining input %d, err %q", rc, out.String(), input.Len(), errb.String())
	}
}

func TestExecCheck(t *testing.T) {
	fakeAgentDaemon(t, true)
	var out, errb bytes.Buffer
	if rc := execCmd([]string{"-check", "-json", "box"}, nil, &out, &errb); rc != 0 {
		t.Fatalf("rc %d, err %q", rc, errb.String())
	}
	var status struct {
		Name  string `json:"name"`
		Ready bool   `json:"ready"`
	}
	if err := json.Unmarshal(out.Bytes(), &status); err != nil || status.Name != "box" || !status.Ready {
		t.Fatalf("status %q, err %v", out.String(), err)
	}
}

func TestExecUsage(t *testing.T) {
	var out, errb bytes.Buffer
	for _, args := range [][]string{{}, {"box"}, {"-t", "-1", "box", "ls"}, {"-check", "box", "ls"}, {"-check", "-dir", "/tmp", "box"}} {
		if rc := execCmd(args, nil, &out, &errb); rc != 2 {
			t.Errorf("%v: rc %d", args, rc)
		}
	}
}

func TestCopyThroughAgentBothWays(t *testing.T) {
	fakeAgentDaemon(t, true)
	local := t.TempDir()
	os.WriteFile(filepath.Join(local, "in.txt"), []byte("payload"), 0o644)
	remote := filepath.Join(t.TempDir(), "vm") + "/" // the "VM" is a folder here

	a, vm, err := parseCp([]string{filepath.Join(local, "in.txt"), "box:" + remote}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	var errb bytes.Buffer
	if handled, rc := agentCopy(context.Background(), a, vm, &errb); !handled || rc != 0 {
		t.Fatalf("upload: handled %v rc %d err %q", handled, rc, errb.String())
	}
	if b, _ := os.ReadFile(filepath.Join(remote, "in.txt")); string(b) != "payload" {
		t.Fatalf("remote content %q", b)
	}

	back := t.TempDir()
	a, vm, err = parseCp([]string{"box:" + filepath.Join(remote, "in.txt"), back + "/"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if handled, rc := agentCopy(context.Background(), a, vm, &errb); !handled || rc != 0 {
		t.Fatalf("download: handled %v rc %d err %q", handled, rc, errb.String())
	}
	if b, _ := os.ReadFile(filepath.Join(back, "in.txt")); string(b) != "payload" {
		t.Fatalf("downloaded content %q", b)
	}

	// A missing local file is reported, not copied half-way.
	a, vm, _ = parseCp([]string{filepath.Join(local, "missing"), "box:" + remote}, io.Discard)
	errb.Reset()
	if _, rc := agentCopy(context.Background(), a, vm, &errb); rc != 1 {
		t.Fatalf("missing file: rc %d err %q", rc, errb.String())
	}
}

func TestCopyFallsBackToSSHWhenHostExecIsOff(t *testing.T) {
	fakeAgentDaemon(t, false)
	a, vm, _ := parseCp([]string{"x", "box:/tmp/"}, io.Discard)
	var errb bytes.Buffer
	if handled, _ := agentCopy(context.Background(), a, vm, &errb); handled {
		t.Fatalf("handled although the policy has no host_exec: %q", errb.String())
	}
}

func TestExecWaitUsesOriginalInstance(t *testing.T) {
	fakeAgentDaemon(t, true)
	if rc := execCmd([]string{"-check", "-wait", "3", "box"}, nil, io.Discard, io.Discard); rc != 0 {
		t.Fatal(rc)
	}
	if rc := execInstance(context.Background(), []string{"-check", "-wait", "3", "box"}, nil, io.Discard, io.Discard, "another"); rc == 0 {
		t.Fatal("followed a replacement VM")
	}
}

func TestExecWaitRejectsUnsupportedProbe(t *testing.T) {
	const reason = "readiness probe rejected"
	fakeExecReply(t, true, helperipc.Response{ExecCode: proto.CodeBadRequest, Error: reason})
	var stderr bytes.Buffer
	if rc := execCmd([]string{"-check", "-wait", "2", "box"}, nil, io.Discard, &stderr); rc != 1 || !strings.Contains(strings.ToLower(stderr.String()), reason) || strings.Contains(stderr.String(), "within") {
		t.Fatalf("status %d: %s", rc, stderr.String())
	}
}

func TestExecWaitStopsAtOlderAgentAndStoppedBoot(t *testing.T) {
	for _, tc := range []struct{ code, want string }{
		{proto.CodeUnsupported, execWaitUnsupported},
		{proto.CodeStopped, execWaitChanged},
		{proto.CodeInstanceChanged, execWaitChanged},
	} {
		fakeExecReply(t, true, helperipc.Response{ExecCode: tc.code, Error: "exec in box: " + tc.code})
		start := time.Now()
		err := waitExec("box", "", 3*time.Second)
		if got := execWaitReason(err); got != tc.want || time.Since(start) > 2*time.Second {
			t.Errorf("%s: reason %q after %s, want %q at once", tc.code, got, time.Since(start), tc.want)
		}
	}
}
