package cli

import (
	"fmt"
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"scuro/internal/term"
)

type secretPromptReady chan struct{}

func (ready secretPromptReady) Write(p []byte) (int, error) {
	select {
	case ready <- struct{}{}:
	default:
	}
	return len(p), nil
}

func TestHiddenSecretTerminalRestored(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
	}{
		{"success", "test secret\r", "test secret"},
		{"end of input", "\x04", ""},
		{"cancel", "\x03", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
			slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer slave.Close()
			settings := func() syscall.Termios {
				t.Helper()
				var tio syscall.Termios
				if err := term.Ioctl(int(slave.Fd()), syscall.TCGETS, unsafe.Pointer(&tio)); err != nil {
					t.Fatal(err)
				}
				return tio
			}
			before := settings()
			ready := make(secretPromptReady, 1)
			type result struct {
				value string
				err   error
			}
			done := make(chan result, 1)
			go func() {
				v, err := readSecretTTYPrompt("Secret: ", slave, ready)
				done <- result{v, err}
			}()
			select {
			case <-ready:
			case <-time.After(2 * time.Second):
				t.Fatal("secret prompt did not open")
			}
			if settings().Lflag&syscall.ECHO != 0 {
				t.Fatal("secret prompt left terminal echo enabled")
			}
			if _, err := master.WriteString(tc.input); err != nil {
				t.Fatal(err)
			}
			select {
			case got := <-done:
				if got.value != tc.want || (got.err == nil) != (tc.want != "") {
					t.Fatalf("unexpected secret prompt result: %v", got.err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("secret prompt did not exit")
			}
			if settings() != before {
				t.Fatal("secret prompt did not restore the terminal")
			}
		})
	}
}
