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

	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("PTY unavailable: %v", err)
	}
	defer master.Close()
	var n, unlock uint32
	if err := term.Ioctl(int(master.Fd()), syscall.TIOCSPTLCK, unsafe.Pointer(&unlock)); err != nil {
		t.Fatal(err)
	}
	if err := term.Ioctl(int(master.Fd()), syscall.TIOCGPTN, unsafe.Pointer(&n)); err != nil {
		t.Fatal(err)
	}
	tty, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer tty.Close()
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
