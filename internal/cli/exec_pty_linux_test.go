package cli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
	"scuro/internal/term"
)

// A terminal must not get the control sequences of a guest that act on the
// host. A file gets every byte.
func TestExecFiltersOutputOnlyForATerminal(t *testing.T) {
	const output = "\x1b[31mred\x1b[0m \x1b]52;c;ZXZpbA==\x07text\x1b[c\x1b]0;title\x1b\\ end"
	vaultCLIBackend(t, func(c net.Conn, _ helperipc.Request) {
		proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{}, helperipc.MaxFrame)
		proto.WriteExecFrame(c, proto.ExecStdout, []byte(output))
		proto.WriteExecFrame(c, proto.ExecStderr, []byte(output))
		proto.WriteExecFrame(c, proto.ExecExit, proto.ExecStatus(0))
	})
	file, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if rc := execInstance(context.Background(), []string{"job", "--", "x"}, nil, file, io.Discard, ""); rc != 0 {
		t.Fatal(rc)
	}
	if got, _ := os.ReadFile(file.Name()); string(got) != output {
		t.Errorf("a file got %q", got)
	}

	master, tty := openPTY(t)
	if rc := execInstance(context.Background(), []string{"job", "--", "x"}, nil, tty, tty, ""); rc != 0 {
		t.Fatal(rc)
	}
	want := strings.Repeat("\x1b[31mred\x1b[0m text end", 2)
	got := make([]byte, 0, len(want))
	read := make(chan struct{})
	go func() {
		defer close(read)
		buf := make([]byte, 4096)
		for !bytes.HasSuffix(got, []byte("end")) || len(got) < len(want) {
			n, err := master.Read(buf)
			if err != nil {
				return
			}
			got = append(got, buf[:n]...)
		}
	}()
	select {
	case <-read:
	case <-time.After(5 * time.Second):
		t.Fatal("the terminal got less output than expected")
	}
	if string(got) != want {
		t.Errorf("the terminal got %q, want %q", got, want)
	}
}

// openPTY is a terminal of 90x20 for a command, and the side that a person sees.
func openPTY(t *testing.T) (master, tty *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("PTY unavailable: %v", err)
	}
	t.Cleanup(func() { master.Close() })
	var n, unlock uint32
	if err := term.Ioctl(int(master.Fd()), syscall.TIOCSPTLCK, unsafe.Pointer(&unlock)); err != nil {
		t.Fatal(err)
	}
	if err := term.Ioctl(int(master.Fd()), syscall.TIOCGPTN, unsafe.Pointer(&n)); err != nil {
		t.Fatal(err)
	}
	setPTYSize(t, master, 90, 20)
	tty, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tty.Close() })
	return master, tty
}

func setPTYSize(t *testing.T, master *os.File, cols, rows uint16) {
	t.Helper()
	ws := [4]uint16{rows, cols}
	if err := term.Ioctl(int(master.Fd()), syscall.TIOCSWINSZ, unsafe.Pointer(&ws)); err != nil {
		t.Fatal(err)
	}
}

func ptySettings(t *testing.T, tty *os.File) (s syscall.Termios) {
	t.Helper()
	if err := term.Ioctl(int(tty.Fd()), syscall.TCGETS, unsafe.Pointer(&s)); err != nil {
		t.Fatal(err)
	}
	return s
}

// screenReader collects what a terminal shows.
type screenReader struct {
	t    *testing.T
	text chan string
	got  string
}

func readScreen(t *testing.T, master *os.File) *screenReader {
	r := &screenReader{t: t, text: make(chan string, 100)}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := master.Read(buf)
			if err != nil {
				return
			}
			r.text <- string(buf[:n])
		}
	}()
	return r
}

func (r *screenReader) until(want string) {
	r.t.Helper()
	timeout := time.After(10 * time.Second)
	for !strings.Contains(r.got, want) {
		select {
		case s := <-r.text:
			r.got += s
		case <-timeout:
			r.t.Fatalf("the terminal shows %q, want %q", r.got, want)
		}
	}
}

// A session with a terminal: the request, the keys, the size, the output and
// the state of the terminal afterwards.
func TestExecTerminal(t *testing.T) {
	type frame struct {
		ch   byte
		data string
	}
	requests, frames := make(chan helperipc.Request, 1), make(chan frame, 100)
	vaultCLIBackend(t, func(c net.Conn, req helperipc.Request) {
		requests <- req
		proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{}, helperipc.MaxFrame)
		proto.WriteExecFrame(c, proto.ExecStdout, []byte("\x1b[?1049h\x1b[2;19rone\ntwo\x1b]52;c;ZXZpbA==\x07."))
		for {
			ch, data, err := proto.ReadExecFrame(c)
			if err != nil {
				return
			}
			frames <- frame{ch, string(data)}
			if string(data) == "x" {
				proto.WriteExecFrame(c, proto.ExecExit, proto.ExecStatus(7))
			}
		}
	})
	next := func(ch byte, data string) {
		t.Helper()
		for {
			select {
			case f := <-frames:
				if f.ch == ch && f.data == data {
					return
				}
				if f.ch != proto.ExecResize { // a window can send its size twice
					t.Fatalf("frame %d %q, want %d %q", f.ch, f.data, ch, data)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("no frame %d %q", ch, data)
			}
		}
	}
	t.Setenv("TERM", "xterm-kitty")
	t.Setenv("COLORTERM", "truecolor")
	master, tty := openPTY(t)
	before := ptySettings(t, tty)
	screen := readScreen(t, master)
	start := func(args ...string) (chan int, *bytes.Buffer) {
		rc, errs := make(chan int, 1), &bytes.Buffer{}
		go func() { rc <- execInstance(context.Background(), args, tty, tty, errs, "") }()
		return rc, errs
	}
	status := func(rc chan int) int {
		t.Helper()
		select {
		case code := <-rc:
			if after := ptySettings(t, tty); after != before {
				t.Errorf("the terminal is not as it was: %+v, want %+v", after, before)
			}
			return code
		case <-time.After(10 * time.Second):
			t.Fatal("the session did not end")
			return 0
		}
	}

	rc, errs := start("-tty", "-instance", "a", "-env", "A=b", "job", "vim", "-R")
	req := <-requests
	if x := req.Exec; x == nil || x.Kind != proto.ExecTTY || *x.Size != (proto.ExecSize{Cols: 90, Rows: 20}) || req.ExpectedInstance != "a" ||
		strings.Join(x.Argv, " ") != "vim -R" || strings.Join(x.Env, " ") != "TERM=xterm-256color COLORTERM=truecolor A=b" {
		t.Fatalf("request %+v %+v", req, req.Exec)
	}
	next(proto.ExecResize, string(proto.ExecSize{Cols: 90, Rows: 20}.Payload()))
	// The line feed goes straight down, and the clipboard is out of reach.
	screen.until("\x1b[?1049h\x1b[2;19rone\ntwo.")
	setPTYSize(t, master, 120, 40)
	syscall.Kill(os.Getpid(), syscall.SIGWINCH) // the PTY is not this process's own terminal
	next(proto.ExecResize, string(proto.ExecSize{Cols: 120, Rows: 40}.Payload()))
	for _, key := range []string{"\x03", "\x1d", "x"} {
		io.WriteString(master, key)
		next(proto.ExecStdin, key)
	}
	if code := status(rc); code != 7 || errs.Len() > 0 {
		t.Errorf("status %d, %q", code, errs)
	}
	screen.until("two.\x1b[?1049l\x1b7\x1b[r\x1b8")

	rc, errs = start("-tty", "job")
	if x := (<-requests).Exec; x == nil || x.Argv[0] != "/bin/sh" || !strings.Contains(x.Argv[2], "exec bash") {
		t.Errorf("without a command: %+v", x)
	}
	next(proto.ExecResize, string(proto.ExecSize{Cols: 120, Rows: 40}.Payload()))
	io.WriteString(master, "~~.")
	if code := status(rc); code != 1 || errs.String() != "Left the session in job. Its programs are stopped.\n" {
		t.Errorf("after the keys to leave: status %d, %q", code, errs)
	}

	// Nothing starts when a terminal is missing or an option does not fit.
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	for _, c := range []struct {
		in   *os.File
		out  io.Writer
		args []string
		code int
		want string
	}{
		{tty, &bytes.Buffer{}, []string{"-tty", "job"}, 1, "must be a terminal"},
		{null, tty, []string{"-tty", "job"}, 1, "must be a terminal"},
		{tty, tty, []string{"-tty", "-json", "job", "sh"}, 2, "-tty"},
		{tty, tty, []string{"-tty", "-no-stdin", "job", "sh"}, 2, "-tty"},
		{tty, tty, []string{"-tty", "-max-bytes", "9", "job", "sh"}, 2, "-tty"},
		{tty, tty, []string{"-tty", "-instance", "a b", "job"}, 2, "Usage"},
	} {
		var errs bytes.Buffer
		if code := execInstance(context.Background(), c.args, c.in, c.out, &errs, ""); code != c.code || !strings.Contains(errs.String(), c.want) {
			t.Errorf("%q: status %d, %q", c.args, code, errs.String())
		}
	}
	if len(requests) > 0 {
		t.Errorf("a refused session asked the service: %+v", <-requests)
	}
}

// A command that stops reading its input does not keep the user in the session:
// the keys to leave, a signal, and too much input end it. The terminal is then as
// before, and the next program gets what the user types next, but not the rest of
// a paste.
func TestExecTerminalLeavesABlockedCommand(t *testing.T) {
	release := make(chan struct{}, 4)
	vaultCLIBackend(t, func(c net.Conn, _ helperipc.Request) {
		proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{}, helperipc.MaxFrame)
		proto.WriteExecFrame(c, proto.ExecStdout, []byte("ready"))
		<-release
	})
	const line = "a line of a long paste\r"
	for _, tc := range []struct {
		name  string
		lines int
		end   string
		want  string
	}{
		{"keys", maxTyped / 2 / len(line), "~~.", "Left the session in job."},
		{"keys on their own", maxTyped / 2 / len(line), "", "Left the session in job."},
		{"signal", maxTyped / 2 / len(line), "", "was interrupted"},
		{"too much input", 3 * maxTyped / len(line), "", "did not take the input"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			master, tty := openPTY(t)
			before := ptySettings(t, tty)
			screen := readScreen(t, master)
			defer func() { release <- struct{}{} }()
			rc, errs := make(chan int, 1), &bytes.Buffer{}
			go func() { rc <- execInstance(context.Background(), []string{"-tty", "job"}, tty, tty, errs, "") }()
			screen.until("ready")
			typed := make(chan struct{})
			go func() {
				defer close(typed)
				io.WriteString(master, strings.Repeat(line, tc.lines)+tc.end)
				for waits := int32(1); waits > 0; time.Sleep(50 * time.Millisecond) {
					const tiocinq = 0x541b // what the session did not read yet
					if term.Ioctl(int(tty.Fd()), tiocinq, unsafe.Pointer(&waits)) != nil {
						return
					}
				}
				switch tc.name {
				case "keys on their own":
					io.WriteString(master, "~~.")
				case "signal":
					syscall.Kill(os.Getpid(), syscall.SIGHUP)
				}
			}()
			select {
			case code := <-rc:
				if code != 1 || !strings.Contains(errs.String(), tc.want) {
					t.Errorf("status %d, %q, want %q", code, errs, tc.want)
				}
			case <-time.After(20 * time.Second):
				t.Fatal("the session did not end")
			}
			<-typed
			if after := ptySettings(t, tty); after != before {
				t.Errorf("the terminal is not as it was: %+v, want %+v", after, before)
			}
			io.WriteString(master, "next\n")
			buf := make([]byte, 100)
			if n, _ := tty.Read(buf); string(buf[:n]) != "next\n" {
				t.Errorf("the next program got %q", buf[:n])
			}
		})
	}
}

func TestTerminalEnv(t *testing.T) {
	for in, want := range map[string]string{
		"xterm-256color": "xterm-256color", "tmux-256color": "tmux-256color", "linux": "linux", "screen": "screen",
		"": "xterm-256color", "alacritty": "xterm-256color", "xterm;rm": "xterm-256color", "xterm-ghostty": "xterm-256color", "foot": "xterm-256color",
	} {
		if got := terminalEnv(in, "x"); len(got) != 1 || got[0] != "TERM="+want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestExecEndsWithItsContext(t *testing.T) {
	closed := make(chan struct{})
	vaultCLIBackend(t, func(c net.Conn, _ helperipc.Request) {
		proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{}, helperipc.MaxFrame)
		io.Copy(io.Discard, c)
		close(closed)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if rc := execInstance(ctx, []string{"job", "--", "sleep", "60"}, nil, io.Discard, io.Discard, ""); rc != 1 {
		t.Fatalf("rc %d", rc)
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the session with the VM stayed open")
	}
}
