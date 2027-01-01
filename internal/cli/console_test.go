package cli

import (
	"bytes"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"scuro/internal/helperipc"
)

// syncBuf is a bytes.Buffer that can be read while it is written.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }

func (s *syncBuf) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func TestConsoleKeys(t *testing.T) {
	for _, tc := range []struct {
		name  string
		in    []string // chunks, as separate reads
		out   string
		leave bool
	}{
		{"plain", []string{"root\r"}, "root\r", false},
		{"leave", []string{"ab\x1dq"}, "ab", true},
		{"leave split across reads", []string{"a\x1d", "q"}, "a", true},
		{"drops after leaving", []string{"\x1dqrm -rf"}, "", true},
		{"twice sends one", []string{"\x1d\x1dq"}, "\x1dq", false},
		{"other key is passed on", []string{"\x1dx"}, "\x1dx", false},
		{"pending key waits", []string{"\x1d"}, "", false},
		{"tilde dot at start leaves", []string{"~."}, "", true},
		{"tilde dot after enter leaves", []string{"ls\r~."}, "ls\r", true},
		{"tilde dot split", []string{"ls\r~", "."}, "ls\r", true},
		{"tilde dot mid line is text", []string{"a~."}, "a~.", false},
		{"control still held", []string{"a\x1d\x11"}, "a", true},
		{"capital", []string{"a\x1dQ"}, "a", true},
		{"double tilde dot leaves", []string{"\r~~."}, "\r", true},
		{"double tilde sends one", []string{"\r~~", "x"}, "\r~x", false},
		{"double tilde and control", []string{"\r~~\r~."}, "\r~\r", true},
		{"tilde other key is passed on", []string{"\r~x"}, "\r~x", false},
		{"tilde alone waits", []string{"\r~"}, "\r", false},
		{"tilde after text line is text", []string{"echo hi\rls ~/x"}, "echo hi\rls ~/x", false},
	} {
		var k consoleKeys
		var out []byte
		leave := false
		for _, c := range tc.in {
			o, l := k.feed([]byte(c))
			out = append(out, o...)
			leave = leave || l
		}
		if string(out) != tc.out || leave != tc.leave {
			t.Errorf("%s: got %q leave=%v, want %q leave=%v", tc.name, out, leave, tc.out, tc.leave)
		}
	}
}

func TestStreamConsole(t *testing.T) {
	// The user types, the guest answers, then the user leaves.
	a, b := net.Pipe() // a: our end; b: the daemon's end
	inR, inW := io.Pipe()
	var out syncBuf
	res := make(chan error, 1)
	go func() { res <- streamConsole(a, inR, &out) }()

	got := make(chan string, 1)
	go func() {
		buf := make([]byte, 16)
		n, _ := b.Read(buf)
		got <- string(buf[:n])
		b.Write([]byte("login: "))
	}()
	inW.Write([]byte("hi"))
	if s := <-got; s != "hi" {
		t.Fatalf("guest got %q", s)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(out.String(), "login: ") {
		time.Sleep(5 * time.Millisecond)
	}
	inW.Write([]byte("\x1dq"))
	select {
	case err := <-res:
		if err != errLeftTerminal {
			t.Error("leaving was reported as the guest ending")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("did not return after Ctrl-] q")
	}
	if !strings.Contains(out.String(), "login: ") {
		t.Errorf("output %q", out.String())
	}
	b.Close()
}

func TestStreamConsoleGuestEnds(t *testing.T) {
	a, b := net.Pipe()
	inR, inW := io.Pipe()
	defer inW.Close()
	var out syncBuf
	res := make(chan error, 1)
	go func() { res <- streamConsole(a, inR, &out) }()
	go func() { b.Write([]byte("bye\r\n")); b.Close() }()
	select {
	case err := <-res:
		if err != nil {
			t.Error("the guest ending was reported as the user leaving")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("did not return when the guest ended")
	}
	if out.String() != "bye\r\n" {
		t.Errorf("output %q", out.String())
	}
}

// A guest that reads nothing does not keep the user in the console. What the user
// typed before the keys to leave still arrives when the guest takes it.
func TestStreamConsoleLeavesABlockedGuest(t *testing.T) {
	for _, reads := range []bool{true, false} {
		a, b := net.Pipe()
		defer b.Close()
		inR, inW := io.Pipe()
		res, got := make(chan error, 1), make(chan string, 1)
		go func() { res <- streamConsole(a, inR, io.Discard) }()
		if reads {
			go func() {
				all, _ := io.ReadAll(b)
				got <- string(all)
			}()
		}
		const typed = "poweroff\r"
		go inW.Write([]byte(typed + "~~."))
		select {
		case err := <-res:
			if err != errLeftTerminal {
				t.Error("leaving was reported as the guest ending")
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the keys to leave did nothing")
		}
		if reads {
			if s := <-got; s != typed {
				t.Errorf("the guest got %q, want %q", s, typed)
			}
		}
	}
}

func TestConsoleUsage(t *testing.T) {
	var so, se bytes.Buffer
	if rc := run([]string{"console"}, &so, &se); rc != 2 || !strings.Contains(se.String(), "Usage: scuro console [-raw] VM") {
		t.Errorf("rc=%d %q", rc, se.String())
	}
}

func TestConsoleHint(t *testing.T) {
	if h := consoleHint(helperipc.VMInfo{Name: "scuro-vm"}); h != "" {
		t.Errorf("a VM without a console got a hint: %q", h)
	}
	if h := consoleHint(helperipc.VMInfo{Name: "debian", Console: true}); h != "    login: scuro console debian" {
		t.Errorf("hint %q", h)
	}
}
