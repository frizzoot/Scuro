package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/filecopy"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
	"scuro/internal/roottar"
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

type execOutputWriter func([]byte) (int, error)

func (f execOutputWriter) Write(p []byte) (int, error) { return f(p) }

func TestExecClosesSessionOnOutputWriteFailure(t *testing.T) {
	rejected := errors.New("export exceeds archive limit")
	for _, tc := range []struct {
		name    string
		channel byte
		writer  io.Writer
		err     error
	}{
		{"archive", proto.ExecStdout, execOutputWriter(func([]byte) (int, error) { return 0, rejected }), rejected},
		{"diagnostics", proto.ExecStderr, execOutputWriter(func(p []byte) (int, error) { return len(p) - 1, nil }), io.ErrShortWrite},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host, guest := net.Pipe()
			defer host.Close()
			defer guest.Close()
			closed := make(chan error, 1)
			go func() {
				r := proto.ExecFrameReader{R: guest}
				if _, _, err := r.ReadFrame(); err != nil {
					closed <- err
					return
				}
				if err := proto.WriteExecFrame(guest, tc.channel, []byte{0x1f, 0x8b, 0x00}); err != nil {
					closed <- err
					return
				}
				// A guest cannot send more output after the sink rejects it.
				closed <- proto.WriteExecFrame(guest, proto.ExecExit, proto.ExecStatus(0))
			}()
			out, diag := io.Writer(io.Discard), io.Writer(io.Discard)
			if tc.channel == proto.ExecStdout {
				out = tc.writer
			} else {
				diag = tc.writer
			}
			_, timedOut, err := runExecSession(host, nil, out, diag, time.Second)
			if timedOut || !errors.Is(err, tc.err) {
				t.Fatalf("expected %v, got %v (timed out: %t)", tc.err, err, timedOut)
			}
			select {
			case err := <-closed:
				if err == nil {
					t.Fatal("left guest session open")
				}
			case <-time.After(time.Second):
				t.Fatal("guest did not observe session closure")
			}
		})
	}
}

// Binary frames can carry a valid archive that the producer ultimately
// rejects. The host must check the final status before using the archive.
func TestExecExportRequiresSuccessfulExit(t *testing.T) {
	var fixture bytes.Buffer
	zip := gzip.NewWriter(&fixture)
	tw := tar.NewWriter(zip)
	for _, dir := range []string{"var", "var/lib", "var/lib/dpkg"} {
		if err := tw.WriteHeader(&tar.Header{Name: dir, Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
			t.Fatal(err)
		}
	}
	const status = "Package: builder-test\nStatus: install ok installed\nVersion: 1\nArchitecture: all\n\n"
	if err := tw.WriteHeader(&tar.Header{Name: "var/lib/dpkg/status", Mode: 0o644, Size: int64(len(status))}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(tw, status); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(tw.Close(), zip.Close()); err != nil {
		t.Fatal(err)
	}

	for _, code := range []int32{0, 7} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			export := func(ctx context.Context, out io.Writer) (error, error) {
				host, guest := net.Pipe()
				defer host.Close()
				defer context.AfterFunc(ctx, func() { host.Close() })()
				go func() {
					defer guest.Close()
					r := proto.ExecFrameReader{R: guest}
					if _, _, err := r.ReadFrame(); err != nil {
						return
					}
					if proto.WriteExecFrame(guest, proto.ExecStdout, fixture.Bytes()) == nil {
						proto.WriteExecFrame(guest, proto.ExecExit, proto.ExecStatus(code))
					}
				}()
				result, _, err := runExecSession(host, nil, out, io.Discard, 0)
				if err != nil {
					return err, nil
				}
				if result != 0 {
					return fmt.Errorf("export exited %d", result), nil
				}
				return nil, nil
			}
			a, err := roottar.Prepare(ctx, t.TempDir(), export, roottar.Controls{Agent: []byte("agent"), Workload: []byte("{}")}, roottar.DefaultLimits())
			if a != nil {
				defer a.Close()
			}
			if code == 0 {
				if err != nil || a == nil || !bytes.Contains(a.Inventory(), []byte("builder-test")) {
					t.Fatalf("valid export: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "export exited 7") || a != nil {
				t.Fatalf("failed export was accepted: %v", err)
			}
		})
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
	remote := filepath.Join(t.TempDir(), "vm") + "/" // the "VM" is a directory here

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

func TestExecStdoutBudget(t *testing.T) {
	fakeAgentDaemon(t, true)
	for _, tc := range []struct {
		args   []string
		code   int
		output string
	}{
		{[]string{"-max-bytes", "3", "box", "cat"}, 3, "ABC"},
		{[]string{"-max-bytes", "2", "box", "cat"}, 1, "AB"},
		{[]string{"-json", "-max-bytes", "2", "box", "cat"}, 1, ""},
		{[]string{"-max-bytes", "0", "box", "cat"}, 2, ""},
		{[]string{"-max-bytes", "1", "-check", "box"}, 2, ""},
	} {
		var out, diag bytes.Buffer
		code := execCmd(tc.args, strings.NewReader("abc"), &out, &diag)
		if code != tc.code || out.String() != tc.output || code == 1 && !strings.Contains(diag.String(), "-max-bytes") {
			t.Errorf("%v: %d %q %q", tc.args, code, out.String(), diag.String())
		}
	}
}

// A request without a reply can have started its command, so Scuro does not say that
// nothing ran, and does not send the request again in another way.
func TestLostServiceReply(t *testing.T) {
	var requests atomic.Int32
	vaultCLIBackend(t, func(net.Conn, helperipc.Request) { requests.Add(1) })
	var out, errs bytes.Buffer
	if rc := execInstance(context.Background(), []string{"-no-stdin", "job", "--", "x"}, nil, &out, &errs, ""); rc == 0 ||
		!strings.Contains(errs.String(), "lost contact with the service before it could confirm whether the command started") {
		t.Errorf("exec: %d %s%s", rc, &out, &errs)
	}
	errs.Reset()
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := cpCmd([]string{file, "job:/scratch/file"}, &out, &errs); rc == 0 || !strings.Contains(errs.String(), "whether the copy started") {
		t.Errorf("cp: %d %s%s", rc, &out, &errs)
	}
	if n := requests.Load(); n != 2 {
		t.Errorf("%d requests for two commands", n)
	}
}
