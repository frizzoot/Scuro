package dashboard

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"scuro/internal/app"
	"scuro/internal/cli"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("PTY unavailable: %v", err)
	}
	t.Cleanup(func() { master.Close() })
	var unlock, number uint32
	if err := term.Ioctl(int(master.Fd()), syscall.TIOCSPTLCK, unsafe.Pointer(&unlock)); err != nil {
		t.Fatal(err)
	}
	if err := term.Ioctl(int(master.Fd()), syscall.TIOCGPTN, unsafe.Pointer(&number)); err != nil {
		t.Fatal(err)
	}
	slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { slave.Close() })
	return master, slave
}

// Another program has the terminal while the reader is on hold: a password
// typed for it must not end up in the dashboard, not even its first letter.
func TestKeyReaderLeavesTheTerminalAloneOnHold(t *testing.T) {
	master, slave := openPTY(t)
	restore, err := term.MakeRaw(int(slave.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	defer restore()
	k := newKeyReader(slave)
	defer k.stop()
	next := func(want string) {
		t.Helper()
		select {
		case b := <-k.keys:
			if string(b) != want {
				t.Fatalf("got %q, want %q", b, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no %q", want)
		}
	}
	master.WriteString("a")
	next("a")
	for range 20 {
		master.WriteString("early") // typed before the hold, so dropped or left
		k.pause()
		term.DropInput(int(slave.Fd()))
		master.WriteString("secret")
		got := make([]byte, 0, 16)
		for buf := make([]byte, 16); len(got) < 6; {
			n, err := term.ReadInput(slave, buf)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, buf[:n]...)
		}
		if string(got) != "secret" {
			t.Fatalf("the other program read %q", got)
		}
		k.unpause()
		master.WriteString("b")
		next("b")
	}
}

// A real PTY exercises raw-mode input, rendering and restoration. Credential
// requests use the real framed socket/daemon handlers in a temporary store;
// unrelated dashboard reads are empty fixtures, not installed-host evidence.
func TestDashboardTypedSecretsWithRealTerminal(t *testing.T) {
	d := typedSecretBackend(t)
	master, slave := openPTY(t)
	var before syscall.Termios
	if err := term.Ioctl(int(slave.Fd()), syscall.TCGETS, unsafe.Pointer(&before)); err != nil {
		t.Fatal(err)
	}
	ws := struct{ Row, Col, X, Y uint16 }{Row: 32, Col: 140}
	if err := term.Ioctl(int(slave.Fd()), syscall.TIOCSWINSZ, unsafe.Pointer(&ws)); err != nil {
		t.Fatal(err)
	}
	be := func(req helperipc.Request) (*helperipc.Response, error) {
		switch req.Op {
		case helperipc.OpSecretListTyped, helperipc.OpSecretSetTyped, helperipc.OpSecretRemove:
			return daemon.Call(app.DaemonSocket, req)
		default:
			return &helperipc.Response{}, nil
		}
	}
	finished := make(chan error, 1)
	go func() { finished <- runDashboard(be, slave, slave, time.Hour, false) }()
	defer func() {
		if finished == nil {
			return
		}
		master.Write([]byte{3})
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Error("terminal dashboard did not exit")
		}
	}()
	chunks := make(chan []byte, 64)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		defer close(chunks)
		buf := make([]byte, 8192)
		for {
			n, err := master.Read(buf)
			if n > 0 {
				select {
				case chunks <- bytes.Clone(buf[:n]):
				case <-stop:
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	var all, pending []byte
	wait := func(want ...string) {
		t.Helper()
		deadline := time.NewTimer(10 * time.Second)
		defer deadline.Stop()
		containsAll := func() bool {
			for _, text := range want {
				if !bytes.Contains(pending, []byte(text)) {
					return false
				}
			}
			return true
		}
		for !containsAll() {
			select {
			case b, ok := <-chunks:
				if !ok {
					t.Fatal("terminal closed before expected screen")
				}
				pending, all = append(pending, b...), append(all, b...)
				if len(all) > 4<<20 {
					t.Fatal("terminal output exceeded test bound")
				}
				if bytes.Contains(all, []byte("DUMMY-PTY")) {
					t.Fatal("terminal echoed a credential")
				}
			case <-deadline.C:
				t.Fatalf("terminal did not reach %q", want)
			}
		}
		pending = nil
	}
	send := func(text string) {
		t.Helper()
		if _, err := master.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	wait("Scuro Dashboard")
	send("5]]")
	wait("No secrets stored")
	send("n")
	// The terminal's own cursor shows where the name is typed.
	wait("New secret name", "\x1b[?25h")
	send("pty-key\r")
	wait("Type for pty-key")
	send("\r")
	wait("Value for pty-key (hidden)")
	send("DUMMY-PTY-HIDDEN\r")
	// Both appear in one screen; PTY reads may deliver that screen together or
	// split it into chunks. Consume it only after both assertions have passed.
	wait("Saved the secret pty-key", "VERSION", "\x1b[?25l")
	if got, err := d.Secrets.Get("pty-key", os.Getuid()); err != nil || got != "DUMMY-PTY-HIDDEN" {
		t.Fatal("terminal did not store the exact value")
	}
	send("\r")
	wait("SECRET pty-key")
	send("e")
	wait("New value for pty-key")
	send("DUMMY-PTY-CANCEL\x1b")
	wait("Cancelled")
	if got, _ := d.Secrets.Get("pty-key", os.Getuid()); got != "DUMMY-PTY-HIDDEN" {
		t.Fatal("cancel changed the stored value")
	}
	send("\x1b")
	send("n")
	wait("New secret name")
	send("pty-login\r\x1b[B\x1b[B\r")
	wait("Username: ")
	send("sample-user\r")
	wait("Password (hidden)")
	send("DUMMY-PTY-LOGIN\r")
	wait("Saved the secret pty-login")
	if auth, err := d.Secrets.ResolveBasic("pty-login", os.Getuid()); err != nil || auth.Username != "sample-user" || auth.Password != "DUMMY-PTY-LOGIN" {
		t.Fatal("terminal did not save the pair")
	}
	send("\x03")
	select {
	case err := <-finished:
		if err != nil {
			t.Fatal(err)
		}
		finished = nil
	case <-time.After(5 * time.Second):
		t.Fatal("dashboard did not exit")
	}
	var after syscall.Termios
	if err := term.Ioctl(int(slave.Fd()), syscall.TCGETS, unsafe.Pointer(&after)); err != nil || before != after {
		t.Fatal("terminal settings were not restored")
	}
	app.SecretInput = slave
	cliDone := make(chan int, 1)
	var cliOut bytes.Buffer
	go func() { cliDone <- cli.SecretCmd([]string{"set", "cli-login", "-type", "login"}, &cliOut, slave) }()
	wait("Username for cli-login")
	send("sample-cli-user\r")
	wait("Password for cli-login (hidden)")
	send("DUMMY-PTY-CLI-PASSWORD\r")
	select {
	case code := <-cliDone:
		if code != 0 {
			t.Fatal("interactive CLI pair failed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("interactive CLI did not finish")
	}
	if auth, err := d.Secrets.ResolveBasic("cli-login", os.Getuid()); err != nil || auth.Username != "sample-cli-user" || auth.Password != "DUMMY-PTY-CLI-PASSWORD" {
		t.Fatal("CLI prompt lost pair values")
	}
	if err := term.Ioctl(int(slave.Fd()), syscall.TCGETS, unsafe.Pointer(&after)); err != nil || before != after {
		t.Fatal("CLI did not restore terminal settings")
	}
	if strings.Contains(string(all), "DUMMY-PTY") {
		t.Fatal("credential reached terminal output")
	}
}
