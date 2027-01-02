package dashboard

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// The dashboard re-execs this test binary as scuro ssh. Simulate a wait
// that receives the terminal's interrupt and returns the normal cancel code.
func init() {
	if os.Getenv("SCURO_TEST_CONNECT_PTY") == "1" && len(os.Args) > 1 && os.Args[1] == "ssh" {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGINT)
		fmt.Println("SSH_WAIT_READY")
		select {
		case <-ch:
			os.Exit(130)
		case <-time.After(8 * time.Second):
			os.Exit(1)
		}
	}
}
func TestExperienceReviewInterrupt(t *testing.T) {
	if os.Getenv("SCURO_TEST_CONNECT_PTY") == "1" {
		be := func(req helperipc.Request) (*helperipc.Response, error) {
			r := &helperipc.Response{}
			if req.Op == helperipc.OpList {
				r.VMs = []helperipc.VMInfo{{Name: "reviewbox", PID: 42, Instance: "i7", State: helperipc.StateRunning, HostPorts: []int{22}}}
			}
			return r, nil
		}
		if err := runDashboard(be, os.Stdin, os.Stdout, time.Hour, false); err != nil {
			t.Fatal(err)
		}
		return
	}
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("PTY unavailable: %v", err)
	}
	defer master.Close()
	var unlock, number uint32
	if err := term.Ioctl(int(master.Fd()), syscall.TIOCSPTLCK, unsafe.Pointer(&unlock)); err != nil {
		t.Fatal(err)
	}
	if err := term.Ioctl(int(master.Fd()), syscall.TIOCGPTN, unsafe.Pointer(&number)); err != nil {
		t.Fatal(err)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer slave.Close()
	ws := struct{ Row, Col, X, Y uint16 }{Row: 32, Col: 140}
	if err := term.Ioctl(int(slave.Fd()), syscall.TIOCSWINSZ, unsafe.Pointer(&ws)); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^TestExperienceReviewInterrupt$")
	cmd.Env = append(os.Environ(), "SCURO_TEST_CONNECT_PTY=1", "HOME="+t.TempDir(), "TERM=xterm-256color", "GORACE=atexit_sleep_ms=0")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	slave.Close()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() {
		if cmd.Process != nil {
			cmd.Process.Kill()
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
			case <-deadline.C:
				t.Fatalf("terminal did not reach %q, output %q", want, all)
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
	// The first frames can arrive in one read, and a diff redraw does not
	// repeat an unchanged row, so wait for both before pressing a key.
	wait("Scuro Dashboard", "reviewbox")
	send("o")
	wait("SSH_WAIT_READY")
	send("\x03")
	// A redraw alone is insufficient. A queued SIGINT can exit the next loop.
	select {
	case err := <-done:
		t.Fatalf("dashboard exited after Ctrl-C during SSH wait: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	send("o")
	wait("SSH_WAIT_READY")
	send("\x03")
	wait("Scuro Dashboard")
	send("q")
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("dashboard no longer handles q")
	}
}
