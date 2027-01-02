package agent

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"scuro/internal/proto"
	"scuro/internal/pty"
	"scuro/internal/workload"
)

// spawnProcess starts spec as the workload's user with the workload's
// restrictions, the same way StartWorkload does, and checks that they took
// effect before returning.
func spawnProcess(s execSpec) (*execProc, error) {
	if s.machine && (s.uid != 0 || s.gid != 0) || !s.machine && (!workload.ValidID(s.uid) || !workload.ValidID(s.gid)) {
		return nil, fmt.Errorf("command identity does not match its workload profile")
	}
	if s.machine && os.Geteuid() != 0 {
		return nil, fmt.Errorf("machine commands require the guest agent's root identity")
	}
	// The agent keeps one end of the input and the output, the command gets the other.
	var p execProc
	var theirs [3]*os.File
	var opened []*os.File
	closeFiles := func(files []*os.File) {
		for _, f := range files {
			f.Close()
		}
	}
	if s.size != nil {
		master, slave, err := openTerminal(*s.size, s.uid)
		if err != nil {
			return nil, err
		}
		opened = []*os.File{slave, master}
		theirs = [3]*os.File{slave, slave, slave}
		p.stdin, p.stdout = terminalInput{master}, master
		p.resize = func(size proto.ExecSize) { pty.Resize(master, size.Cols, size.Rows) }
	} else {
		var ours [3]*os.File
		for i := range ours {
			r, w, err := os.Pipe()
			if err != nil {
				closeFiles(opened)
				return nil, err
			}
			opened = append(opened, r, w)
			theirs[i], ours[i] = w, r
			if i == 0 {
				theirs[i], ours[i] = r, w
			}
		}
		p.stdin, p.stdout, p.stderr = ours[0], ours[1], ours[2]
	}
	cmd := &exec.Cmd{
		Path: s.argv[0], Args: s.argv, Env: s.env, Dir: s.dir,
		Stdin: theirs[0], Stdout: theirs[1], Stderr: theirs[2],
		SysProcAttr: &syscall.SysProcAttr{
			Setsid:     true,
			Setctty:    s.size != nil,
			Credential: &syscall.Credential{Uid: uint32(s.uid), Gid: uint32(s.gid), Groups: []uint32{}},
		},
	}
	start := func() error { return startRestricted(cmd.Start) }
	if s.machine {
		// Ordinary machine programs need root capabilities and setuid sudo,
		// just like its initial workload. Requests cannot select this mode.
		cmd.SysProcAttr.Credential = nil
		start = cmd.Start
	}
	done, err := startChild(cmd, start)
	if err != nil {
		closeFiles(opened)
		return nil, err
	}
	closeFiles(theirs[:])
	pid := cmd.Process.Pid
	p.kill = func() { syscall.Kill(-pid, syscall.SIGKILL) }
	if s.size != nil {
		p.kill = func() { killSession(pid) }
	}
	if !s.machine {
		if _, err := confirmHardened(pid); err != nil {
			p.kill()
			<-done
			closeFiles(opened)
			return nil, fmt.Errorf("command not started: %w", err)
		}
	}
	p.wait = func() int32 {
		st := <-done
		switch {
		case st.Exited():
			return int32(st.ExitStatus())
		case st.Signaled():
			return 128 + int32(st.Signal())
		}
		return -1
	}
	return &p, nil
}
