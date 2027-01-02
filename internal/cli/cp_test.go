package cli

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

func TestVMPath(t *testing.T) {
	for _, c := range []struct {
		in   string
		name string
		ok   bool
	}{
		{"pi-box:/tmp/x", "pi-box", true},
		{"scuro@pi-box.scuro:", "pi-box", true},
		{"./a:b", "", false},
		{"/etc/hosts", "", false},
		{"file.txt", "", false},
		{":x", "", false},
		{"bad user@pi-box:x", "", false},
		{"Upper:x", "Upper", false},
	} {
		n, ok := vmPath(c.in)
		if n != c.name || ok != c.ok {
			t.Errorf("%q: got %q %v", c.in, n, ok)
		}
	}
}

func TestParseCp(t *testing.T) {
	_, vm, err := parseCp([]string{"-r", "a", "b", "pi-box:/tmp/"}, io.Discard)
	if err != nil || vm != "pi-box" {
		t.Fatalf("upload: %q %v", vm, err)
	}
	_, vm, err = parseCp([]string{"pi-box:/x", "pi-box:/y", "."}, io.Discard)
	if err != nil || vm != "pi-box" {
		t.Fatalf("download: %q %v", vm, err)
	}
	for _, bad := range [][]string{
		{"a"}, {"a", "b"}, {"x:/a", "y:/b"}, {"x:/a", "y:/b", "."}, {"a", "x:/b", "y:/c"}, {"-port", "70000", "a", "x:/"},
	} {
		if _, _, err := parseCp(bad, io.Discard); err == nil {
			t.Errorf("%v must fail", bad)
		}
	}
}

func TestCpArgv(t *testing.T) {
	a, _, err := parseCp([]string{"-r", "-port", "2222", "-i", "/k", "--", "-weird", "pi-box:/y"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(cpArgv("/usr/bin/scuro", a, "", ""), " ")
	want := "scp -s -o ProxyCommand='/usr/bin/scuro' ssh -stdio -port 2222 %h -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -r -i /k -o IdentitiesOnly=yes -- -weird pi-box.scuro:/y"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestQualifyVMPath(t *testing.T) {
	for in, want := range map[string]string{
		"pi-box:/tmp": "pi-box.scuro:/tmp", "u@pi-box:x": "u@pi-box.scuro:x", "a.scuro:": "a.scuro:", "./a:b": "./a:b", "f": "f",
	} {
		if got := qualifyVMPath(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestExplicitAgentCopyReportsPolicyRefusal(t *testing.T) {
	vaultCLIBackend(t, func(c net.Conn, req helperipc.Request) {
		if req.Op != helperipc.OpExec || req.Name != "vm" {
			t.Error("wrong agent copy request")
		}
		proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{Error: proto.MsgHostExecOff}, helperipc.MaxFrame)
	})
	t.Setenv("PATH", t.TempDir())
	var output bytes.Buffer
	if code := cpCmd([]string{"-transport", "agent", "local", "vm:/remote"}, io.Discard, &output); code != 1 ||
		!strings.Contains(output.String(), "disabled by the VM policy") {
		t.Fatal("explicit agent copy did not report the policy refusal")
	}
}

// copyBox answers for one running VM, box, on boot "a". Each agent copy goes
// to session.
func copyBox(t *testing.T, session func(net.Conn, helperipc.Request)) {
	t.Helper()
	vaultCLIBackend(t, func(c net.Conn, req helperipc.Request) {
		switch {
		case req.Op == helperipc.OpList:
			proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{VMs: []helperipc.VMInfo{{Name: "box", Instance: "a", HostPorts: []int{22}}}}, helperipc.MaxFrame)
		case req.Op != helperipc.OpExec || session == nil:
			proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{Error: proto.MsgHostExecOff}, helperipc.MaxFrame)
		case req.ExpectedInstance != "" && req.ExpectedInstance != "a":
			proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{Error: "exec in box: " + proto.CodeInstanceChanged}, helperipc.MaxFrame)
		default:
			proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{}, helperipc.MaxFrame)
			session(c, req)
		}
	})
}

// sendFile answers a download with a tar stream of one file.
func sendFile(c net.Conn, name string, body []byte, whole bool) {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	w.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))})
	w.Write(body)
	w.Close()
	data := b.Bytes()
	if !whole {
		data = data[:600]
	}
	for chunk := range slices.Chunk(data, proto.MaxExecChunk) {
		proto.WriteExecFrame(c, proto.ExecStdout, chunk)
	}
}

func TestCpForAProgram(t *testing.T) {
	copyBox(t, func(c net.Conn, req helperipc.Request) {
		sendFile(c, "result.txt", []byte("done"), true)
		proto.WriteExecFrame(c, proto.ExecExit, proto.ExecStatus(0))
	})
	dir := t.TempDir()
	var out, errb bytes.Buffer
	if rc := cpCmd([]string{"-json", "-instance", "a", "box:/tmp/result.txt", dir}, &out, &errb); rc != 0 || errb.Len() != 0 {
		t.Fatalf("%d: %s", rc, errb.String())
	}
	var got map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got["schema_version"] != 1.0 || got["action"] != "cp" || got["name"] != "box" || got["transport"] != "agent" {
		t.Fatalf("%v: %s", err, out.String())
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "result.txt")); string(b) != "done" {
		t.Fatalf("copied %q", b)
	}

	// Another boot has the name now: nothing is copied, through either transport.
	for _, transport := range []string{"auto", "agent", "ssh"} {
		out.Reset()
		errb.Reset()
		if rc := cpCmd([]string{"-json", "-transport", transport, "-instance", "old", "box:/tmp/result.txt", t.TempDir()}, &out, &errb); rc != 1 ||
			out.Len() != 0 || !strings.Contains(errb.String(), replacedText("box")) {
			t.Errorf("%s: %d %q %q", transport, rc, out.String(), errb.String())
		}
	}
	for _, id := range []string{"", "a b"} {
		if rc := cpCmd([]string{"-instance", id, "box:/tmp/result.txt", dir}, io.Discard, io.Discard); rc != 2 {
			t.Errorf("instance %q: %d", id, rc)
		}
	}
}

func TestCpRefusesAFileThatWasNotRequested(t *testing.T) {
	closed := make(chan bool, 1)
	copyBox(t, func(c net.Conn, req helperipc.Request) {
		sendFile(c, "notes.txt", []byte("theirs"), true)
		// A copy that was refused does not wait for the rest.
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err := io.Copy(io.Discard, c)
		closed <- err == nil
	})
	dir := t.TempDir()
	notes := filepath.Join(dir, "notes.txt")
	os.WriteFile(notes, []byte("mine"), 0o600)
	var errb bytes.Buffer
	if rc := cpCmd([]string{"box:/tmp/result.txt", dir}, io.Discard, &errb); rc != 1 || !strings.Contains(errb.String(), `Only "result.txt" was requested`) {
		t.Fatalf("%d: %s", rc, errb.String())
	}
	if b, _ := os.ReadFile(notes); string(b) != "mine" {
		t.Fatalf("notes.txt is now %q", b)
	}
	if !<-closed {
		t.Fatal("the connection stayed open")
	}
}

// The limit is for all sources together, and the copy never changes to SSH.
func TestCpLimit(t *testing.T) {
	copyBox(t, func(c net.Conn, req helperipc.Request) {
		sendFile(c, path.Base(req.Exec.Path), make([]byte, 600<<10), true)
		proto.WriteExecFrame(c, proto.ExecExit, proto.ExecStatus(0))
	})
	for limit, want := range map[string]int{"2": 0, "1": 1} {
		dir := t.TempDir()
		var errb bytes.Buffer
		rc := cpCmd([]string{"-max-mib", limit, "box:/tmp/a", "box:/tmp/b", dir}, io.Discard, &errb)
		files, _ := os.ReadDir(dir)
		if rc != want || len(files) != 2-want || want == 1 && !strings.Contains(errb.String(), "size limit") {
			t.Errorf("%s MiB: status %d, %d files: %s", limit, rc, len(files), &errb)
		}
	}
	for _, args := range [][]string{
		{"-max-mib", "0", "box:/a", "."}, {"-max-mib", "-1", "box:/a", "."}, {"-max-mib", "1", "a", "box:/"},
		{"-max-mib", "1", "-transport", "ssh", "box:/a", "."}, {"-max-mib", "1", "me@box:/a", "."},
	} {
		if rc := cpCmd(args, io.Discard, io.Discard); rc != 2 {
			t.Errorf("%q: status %d", args, rc)
		}
	}
}

func TestCpReportsTheReasonFromTheVM(t *testing.T) {
	copyBox(t, func(c net.Conn, req helperipc.Request) {
		proto.WriteExecFrame(c, proto.ExecStderr, []byte("open /root/x: permission \x1b[31mdenied\n"))
		proto.WriteExecFrame(c, proto.ExecExit, proto.ExecStatus(1))
	})
	big := filepath.Join(t.TempDir(), "big")
	os.WriteFile(big, make([]byte, 4<<20), 0o600)
	for _, args := range [][]string{{"box:/root/x", t.TempDir()}, {big, "box:/root/x"}} {
		var errb bytes.Buffer
		if rc := cpCmd(args, io.Discard, &errb); rc != 1 || !strings.Contains(errb.String(), "box failed: open /root/x: permission ?[31mdenied\n") || strings.Count(errb.String(), "\n") != 1 {
			t.Errorf("%v: %d %q", args, rc, errb.String())
		}
	}
}

// Closing standard input ends the copy: a cancelled upload ends the stream, so
// that the VM can clean up, and a cancelled download removes its part.
func TestCpStdinCancel(t *testing.T) {
	started, ended := make(chan bool, 1), make(chan bool, 1)
	copyBox(t, func(c net.Conn, req helperipc.Request) {
		if req.Exec.Kind == proto.ExecGet {
			sendFile(c, "big", make([]byte, 4096), false)
			started <- true
			io.Copy(io.Discard, c)
			ended <- true
			return
		}
		for i := 0; ; i++ {
			ch, _, err := proto.ReadExecFrame(c)
			if i == 0 {
				started <- true
				time.Sleep(100 * time.Millisecond) // the rest of the file does not fit in the socket
			}
			if err != nil || ch == proto.ExecStdinEOF {
				ended <- err == nil
				break
			}
		}
		proto.WriteExecFrame(c, proto.ExecStderr, []byte("unexpected EOF"))
		proto.WriteExecFrame(c, proto.ExecExit, proto.ExecStatus(1))
	})
	big := filepath.Join(t.TempDir(), "big")
	os.WriteFile(big, make([]byte, 64<<20), 0o600)
	dir := t.TempDir()
	old := cancelStdin
	t.Cleanup(func() { cancelStdin = old })
	for _, args := range [][]string{{big, "box:/tmp/"}, {"box:/tmp/big", dir}} {
		in, hold := io.Pipe()
		cancelStdin = in
		var out, errb bytes.Buffer
		done := make(chan int)
		go func() { done <- cpCmd(append([]string{"-stdin-cancel", "-json"}, args...), &out, &errb) }()
		<-started
		hold.Close()
		if rc := <-done; rc != 1 || out.Len() != 0 || !strings.Contains(errb.String(), "The copy was cancelled") {
			t.Errorf("%v: %d %q %q", args, rc, out.String(), errb.String())
		}
		if !<-ended {
			t.Errorf("%v: the VM saw a lost connection", args)
		}
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("the download left %v", left)
	}
}

// For a program, scp runs as a child that asks nothing, and its messages
// become one error.
func TestCpForAProgramThroughSSH(t *testing.T) {
	copyBox(t, nil)
	bin, record := t.TempDir(), filepath.Join(t.TempDir(), "args")
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	t.Setenv("RECORD", record)
	scp := func(body string) {
		if err := os.WriteFile(filepath.Join(bin, "scp"), []byte("#!/bin/sh\nprintf '%s ' \"$@\" >\"$RECORD\"\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		rc := cpCmd(args, &out, &errb)
		return rc, out.String(), errb.String()
	}
	scp("echo noise; exit 0")
	rc, out, errs := run("-json", "-instance", "a", "x", "box:/tmp/")
	if rc != 0 || !strings.Contains(out, `"transport": "ssh"`) || strings.Contains(out, "noise") || errs != "" {
		t.Fatalf("%d %q %q", rc, out, errs)
	}
	if b, _ := os.ReadFile(record); !strings.Contains(string(b), " forward -stdio -login -instance a box 22 ") || !strings.Contains(string(b), " BatchMode=yes ") {
		t.Fatalf("scp got %s", b)
	}
	for body, want := range map[string]string{
		"echo 'scp: /tmp/x: No such file or directory' >&2; exit 1":                                     "Error: The copy to box failed: /tmp/x: No such file or directory\n",
		"echo 'Error: The host may not reach port 22' >&2; echo 'scp: Connection closed' >&2; exit 255": "Error: The copy to box failed: The host may not reach port 22\n",
		"echo 'me@box.scuro: Permission denied (publickey).' >&2; exit 255":                             "accepted no key",
		"echo '@@@@' >&2; echo 'Host key verification failed.' >&2; exit 255":                           "scuro ssh -forget box",
		"exit 7": "Error: The copy to box failed: exit status 7\n",
	} {
		scp(body)
		if rc, out, errs := run("-json", "x", "box:/tmp/"); rc != 1 || out != "" || !strings.Contains(errs, want) {
			t.Errorf("%s: %d %q %q", body, rc, out, errs)
		}
	}
	scp("exec sleep 30")
	old := cancelStdin
	t.Cleanup(func() { cancelStdin = old })
	cancelStdin = strings.NewReader("")
	if rc, out, errs := run("-stdin-cancel", "-json", "x", "box:/tmp/"); rc != 1 || out != "" || !strings.Contains(errs, "The copy was cancelled") {
		t.Errorf("cancel: %d %q %q", rc, out, errs)
	}
}
