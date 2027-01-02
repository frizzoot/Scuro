package cli

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

func TestPeerSetupInterrupted(t *testing.T) {
	if path := os.Getenv("SCURO_TEST_PEER_MARKER"); path != "" {
		rollback := false
		failed := errors.New("injected failure")
		err := withPeerSetupMarker(path, func() error {
			defer func() { rollback = true }()
			// A thread gets its own signals before its call returns. Those of the
			// process can arrive after the end of this function.
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGHUP, syscall.SIGTERM} {
				if err := syscall.Tgkill(os.Getpid(), syscall.Gettid(), sig); err != nil {
					return err
				}
			}
			if _, err := os.Stat(path); err != nil {
				return err
			}
			return failed
		})
		if err != failed || !rollback {
			t.Fatalf("rollback=%v err=%v", rollback, err)
		}
		return
	}
	path := filepath.Join(t.TempDir(), "marker")
	cmd := exec.Command(os.Args[0], "-test.run=^TestPeerSetupInterrupted$")
	cmd.Env = append(os.Environ(), "SCURO_TEST_PEER_MARKER="+path)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, output)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("marker left after interrupt: %v", err)
	}
}
