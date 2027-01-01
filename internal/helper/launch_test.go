package helper

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// launchForTest starts script in place of QEMU, with its messages in the QEMU
// log of a VM named demo that already has the text before.
func launchForTest(t *testing.T, s *Server, before string, command ...string) (q *qemuProcess, from int64) {
	t.Helper()
	if err := os.MkdirAll(s.cfg.LogDir, 0o711); err != nil {
		t.Fatal(err)
	}
	log, err := os.Create(filepath.Join(s.cfg.LogDir, "demo"+qemuLogExt))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	n, err := log.WriteString(before)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Stderr = log
	if q, err = startQEMU(cmd); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(q.kill)
	return q, int64(n)
}

// QEMU that cannot set up a VM ends. The start then fails at once and has
// QEMU's reason.
func TestQEMUThatEndsFailsTheStart(t *testing.T) {
	for name, c := range map[string]struct{ before, script, want string }{
		"reason": {"", `echo "qemu-system-x86_64: -device nosuch: 'nosuch' is not a valid device model name" >&2; exit 1`,
			"helper: QEMU could not start demo: -device nosuch: 'nosuch' is not a valid device model name"},
		"first of two reasons": {"", `echo "Could not access KVM kernel module: Permission denied" >&2; echo "qemu-system-x86_64: failed to initialize kvm: Permission denied" >&2; exit 1`,
			"helper: QEMU could not start demo: Could not access KVM kernel module: Permission denied"},
		"after a warning": {"", `echo "qemu-system-x86_64: warning: host does not support a feature" >&2; echo "qemu-system-x86_64: cannot set up guest memory 'mem': Cannot allocate memory" >&2; exit 1`,
			"helper: QEMU could not start demo: cannot set up guest memory 'mem': Cannot allocate memory"},
		"after another program": {"the TPM wrote this\n", `printf 'qemu-system-x86_64: no \033[2Jcard\n' >&2; exit 1`,
			"helper: QEMU could not start demo: no ?[2Jcard"},
		"no reason":         {"the TPM wrote this\n", `exit 3`, "helper: QEMU could not start demo: exit status 3"},
		"no reason, status": {"", `exit 0`, "helper: QEMU could not start demo: it gave no reason"},
	} {
		t.Run(name, func(t *testing.T) {
			s := testServer(t)
			q, from := launchForTest(t, s, c.before, "sh", "-c", c.script)
			begin := time.Now()
			err := q.waitReady(filepath.Join(t.TempDir(), "qmp.sock"), os.Getuid(), time.Minute)
			if !errors.Is(err, errQEMUEnded) {
				t.Fatal(err)
			}
			if took := time.Since(begin); took > 20*time.Second {
				t.Errorf("noticed after %s", took)
			}
			if got := s.launchError("demo", q, err, from).Error(); got != c.want {
				t.Errorf("got  %s\nwant %s", got, c.want)
			}
		})
	}
}

func TestQEMUReady(t *testing.T) {
	s := testServer(t)
	q, from := launchForTest(t, s, "", "sleep", "60")
	sock, got := fakeQMP(t)
	if err := q.waitReady(sock, os.Getuid(), time.Minute); err != nil {
		t.Fatal(err)
	}
	<-got // qmp_capabilities
	if c := <-got; c != `{"execute":"query-status"}` {
		t.Errorf("asked QEMU for %s", c)
	}

	// A QEMU that hangs has a limit, with and without its socket.
	silent := filepath.Join(t.TempDir(), "qmp.sock")
	err := q.waitReady(silent, os.Getuid(), 50*time.Millisecond)
	if err == nil || errors.Is(err, errQEMUEnded) {
		t.Errorf("no socket: %v", err)
	}
	l, err := net.Listen("unix", silent)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err = q.waitReady(silent, os.Getuid(), 50*time.Millisecond); err == nil || errors.Is(err, errQEMUEnded) {
		t.Errorf("silent socket: %v", err)
	} else if text := s.launchError("demo", q, err, from).Error(); !strings.HasPrefix(text, "helper: QEMU did not set up demo: ") {
		t.Error(text)
	}
}

// QEMU opens its socket first, so a connection can break because QEMU ends.
func TestQEMUEndsWithAnOpenConnection(t *testing.T) {
	s := testServer(t)
	sock := filepath.Join(t.TempDir(), "qmp.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	q, _ := launchForTest(t, s, "", "sleep", "60")
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		c.Close()
		time.Sleep(50 * time.Millisecond)
		q.cmd.Process.Kill()
	}()
	if err := q.waitReady(sock, os.Getuid(), time.Minute); !errors.Is(err, errQEMUEnded) {
		t.Errorf("got %v", err)
	}
}

// The same with a real QEMU, where there is one.
func TestRealQEMULaunch(t *testing.T) {
	path, err := exec.LookPath("qemu-system-x86_64")
	if err != nil {
		t.Skip("no qemu-system-x86_64")
	}
	s := testServer(t)
	sock := filepath.Join(t.TempDir(), "qmp.sock")
	args := []string{path, "-S", "-nodefaults", "-no-user-config", "-display", "none", "-accel", "tcg", "-m", "64", "-qmp", "unix:" + sock + ",server=on,wait=off"}
	q, from := launchForTest(t, s, "", args...)
	if err := q.waitReady(sock, os.Getuid(), time.Minute); err != nil {
		t.Fatal(s.launchError("demo", q, err, from))
	}
	q.kill()
	q, from = launchForTest(t, s, "", append(args, "-device", "nosuch")...)
	err = q.waitReady(sock, os.Getuid(), time.Minute)
	if !errors.Is(err, errQEMUEnded) {
		t.Fatal(err)
	}
	if got := s.launchError("demo", q, err, from).Error(); got != "helper: QEMU could not start demo: -device nosuch: 'nosuch' is not a valid device model name" {
		t.Error(got)
	}
}
