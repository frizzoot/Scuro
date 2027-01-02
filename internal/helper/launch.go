package helper

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"scuro/internal/sandbox"
)

// launchLimit is how long QEMU gets to set up a VM. A VM with a GPU and much
// memory can need many seconds, and the end of QEMU is noticed at once, so the
// limit only stops a QEMU that hangs.
const launchLimit = 90 * time.Second

// errQEMUEnded is the cause when QEMU ended before the VM was set up.
var errQEMUEnded = errors.New("QEMU ended")

// qemuProcess is a started QEMU. A process gives its result only once, but the
// start and the cleanup both need it.
type qemuProcess struct {
	cmd   *exec.Cmd
	ended chan struct{} // closed when QEMU has ended
	err   error         // how it ended, set before ended is closed
}

// qemuCommand prepares QEMU for a VM. The caller owns all files through Start.
func (s *Server) qemuCommand(argv []string, r *running, uid int, stderr, vsockDev, cgf *os.File, spec *sandbox.Spec) (*exec.Cmd, error) {
	cmd := &exec.Cmd{
		Path:   argv[0],
		Args:   argv,
		Env:    []string{},
		Dir:    r.runDir,
		Stderr: stderr,
		// The first extra file becomes descriptor 3, which is vm.VsockFD.
		ExtraFiles: []*os.File{vsockDev},
	}
	account := &syscall.Credential{Uid: uint32(uid), Gid: uint32(uid), Groups: []uint32{uint32(s.cfg.KVMGid)}}
	if err := confine(cmd, account, int(cgf.Fd()), spec); err != nil {
		return nil, err
	}
	return cmd, nil
}

func startQEMU(cmd *exec.Cmd) (*qemuProcess, error) {
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	q := &qemuProcess{cmd: cmd, ended: make(chan struct{})}
	go func() {
		q.err = cmd.Wait()
		close(q.ended)
	}()
	return q, nil
}

// wait returns how QEMU ended, when it has.
func (q *qemuProcess) wait() error {
	<-q.ended
	return q.err
}

func (q *qemuProcess) kill() {
	q.cmd.Process.Kill()
	<-q.ended
}

// waitReady waits until QEMU answers commands. It does that after it has set up
// every device of the VM. If it cannot set up the VM, it ends.
func (q *qemuProcess) waitReady(socket string, uid int, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	for {
		err := qmpRun(socket, uid, "query-status", time.Until(deadline))
		if err == nil {
			return nil
		}
		missing := errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED)
		pause := 25 * time.Millisecond
		if !missing {
			// The connection of a QEMU that ends breaks a moment earlier.
			pause = time.Second
		}
		select {
		case <-q.ended:
			return errQEMUEnded
		case <-time.After(pause):
		}
		if !missing || time.Now().After(deadline) {
			return err
		}
	}
}

// launchError words a start that QEMU could not do, with the reason that QEMU
// wrote in its log after the position from.
func (s *Server) launchError(name string, q *qemuProcess, err error, from int64) error {
	if !errors.Is(err, errQEMUEnded) {
		return fmt.Errorf("helper: QEMU did not set up %s: %w", name, err)
	}
	why := s.qemuReason(name, from)
	if why == "" {
		why = "it gave no reason"
		if end := q.wait(); end != nil {
			why = end.Error()
		}
	}
	return fmt.Errorf("helper: QEMU could not start %s: %s", name, why)
}

// qemuReason returns the first message in the QEMU log of name after the
// position from. What follows it is usually a result of the same problem.
func (s *Server) qemuReason(name string, from int64) string {
	f, _, err := s.openLog(name, qemuLogExt)
	if err != nil {
		return ""
	}
	defer f.Close()
	text, _ := io.ReadAll(io.NewSectionReader(f, from, 4<<10))
	for line := range strings.Lines(sanitize(text)) {
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, filepath.Base(s.cfg.QEMU)+": ")
		if line != "" && !strings.HasPrefix(line, "warning: ") {
			return line
		}
	}
	return ""
}
