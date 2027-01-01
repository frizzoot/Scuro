package agent

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"scuro/internal/policy"
	"scuro/internal/proto"
)

// terminalSession runs a shell script as the workload's user, as the agent does
// it in a VM. size is nil for a session without a terminal.
func terminalSession(t *testing.T, size *proto.ExecSize, script string) *execHost {
	t.Helper()
	execCtx.Store(&execContext{uid: 1000, gid: 1000, dir: "/"})
	host, guest := net.Pipe()
	kind := proto.ExecRun
	if size != nil {
		kind = proto.ExecTTY
	}
	h := &execHost{t: t, c: host, done: make(chan struct{})}
	go func() {
		defer close(h.done)
		handleExec(guest, proto.InboundHeader{From: policy.PeerHost, Exec: &proto.ExecRequest{
			Kind: kind, Argv: []string{"/bin/sh", "-c", script}, Env: []string{"TERM=xterm"}, Size: size}})
	}()
	if rep := readReply(t, host); rep.Code != proto.CodeOK {
		t.Fatalf("%q: %+v", script, rep)
	}
	return h
}

type execHost struct {
	t    *testing.T
	c    net.Conn
	done chan struct{} // the agent has finished with the session
	out  bytes.Buffer
}

// until reads output until it has text.
func (h *execHost) until(text string) {
	h.t.Helper()
	h.c.SetReadDeadline(time.Now().Add(10 * time.Second))
	for !strings.Contains(h.out.String(), text) {
		ch, data, err := proto.ReadExecFrame(h.c)
		if err != nil || ch != proto.ExecStdout {
			h.t.Fatalf("waiting for %q: frame %d %q, %v, after %q", text, ch, data, err, h.out.String())
		}
		h.out.Write(data)
	}
}

func (h *execHost) send(ch byte, data []byte) {
	h.t.Helper()
	h.c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := proto.WriteExecFrame(h.c, ch, data); err != nil {
		h.t.Fatal(err)
	}
}

func (h *execHost) end() (string, int32) {
	h.t.Helper()
	out, errs, code := drain(h.t, h.c)
	if errs != "" {
		h.t.Errorf("a terminal has separate error output %q", errs)
	}
	h.out.WriteString(out)
	return h.out.String(), code
}

func gone(pid int) bool {
	state, _ := processSession(pid)
	return state == "" || state == "Z"
}

func TestTerminalSessions(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to switch user")
	}
	if !inReaperProcess(t) {
		return
	}
	size := &proto.ExecSize{Cols: 100, Rows: 30}

	h := terminalSession(t, size, `test -t 0 && test -t 1 && test -t 2 && echo terminal
stty size; test -O "$(tty)" && : < "$(tty)" && echo mine; : < /dev/tty && echo controlling; echo failed >&2; exit 3`)
	if out, code := h.end(); code != 3 || out != "terminal\r\n30 100\r\nmine\r\ncontrolling\r\nfailed\r\n" {
		t.Errorf("exit %d, %q", code, out)
	}

	h = terminalSession(t, size, `trap 'stty size; exit 5' WINCH; echo ready; while :; do sleep 0.05; done`)
	h.until("ready")
	h.send(proto.ExecResize, proto.ExecSize{Cols: 132, Rows: 43}.Payload())
	if out, code := h.end(); code != 5 || !strings.HasSuffix(out, "43 132\r\n") {
		t.Errorf("after a resize: exit %d, %q", code, out)
	}

	// Keys reach the program through the terminal: an echo, and Ctrl-C.
	h = terminalSession(t, size, `read x; echo "got $x"; exec sleep 60`)
	h.send(proto.ExecStdin, []byte("keys\r"))
	h.until("keys\r\ngot keys\r\n")
	h.send(proto.ExecStdin, []byte{0x03})
	if _, code := h.end(); code != 130 {
		t.Errorf("Ctrl-C: exit %d", code)
	}

	// A lost connection ends every job of the shell, in its own group too.
	h = terminalSession(t, size, `set -m; sleep 60 & a=$!; sleep 60 & echo "jobs $a $! $$."; trap '' HUP; wait; sleep 60`)
	h.until(".\r\n")
	var pids [3]int
	if _, err := fmt.Sscanf(h.out.String(), "jobs %d %d %d.", &pids[0], &pids[1], &pids[2]); err != nil {
		t.Fatalf("%q: %v", h.out.String(), err)
	}
	for _, pid := range pids {
		if _, sid := processSession(pid); sid != pids[2] {
			t.Errorf("process %d is in session %d, want %d", pid, sid, pids[2])
		}
	}
	h.c.Close()
	<-h.done
	for _, pid := range pids {
		for end := time.Now().Add(5 * time.Second); !gone(pid); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("process %d still runs", pid)
			}
		}
	}
}

// Nothing reads the connection while a command does not take its input, and
// the command must still end when the host goes away.
func TestUnreadInputDoesNotHideALostHost(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to switch user")
	}
	if !inReaperProcess(t) {
		return
	}
	execProbe = 20 * time.Millisecond
	h := terminalSession(t, nil, `echo $$.; exec sleep 60`)
	h.until(".\n")
	pid, err := strconv.Atoi(strings.TrimSpace(strings.Split(h.out.String(), ".")[0]))
	if err != nil {
		t.Fatal(err)
	}
	h.c.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
	for proto.WriteExecFrame(h.c, proto.ExecStdin, make([]byte, proto.MaxExecChunk)) == nil { // until the pipe is full
	}
	if gone(pid) {
		t.Fatal("the command ended before the host went away")
	}
	h.c.Close()
	select {
	case <-h.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the command kept running after the host disconnected")
	}
}
