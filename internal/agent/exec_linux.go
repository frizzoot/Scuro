package agent

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

// spawnProcess starts spec as the workload's user with the workload's
// restrictions, the same way StartWorkload does, and checks that they took
// effect before returning.
func spawnProcess(s execSpec) (*execProc, error) {
	if s.machine && (s.uid != 0 || s.gid != 0) || !s.machine && (!validWorkloadID(s.uid) || !validWorkloadID(s.gid)) {
		return nil, fmt.Errorf("command identity does not match its workload profile")
	}
	if s.machine && os.Geteuid() != 0 {
		return nil, fmt.Errorf("machine commands require the guest agent's root identity")
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		return nil, err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		outR.Close()
		outW.Close()
		return nil, err
	}
	closeAll := func() {
		for _, f := range []*os.File{inR, inW, outR, outW, errR, errW} {
			f.Close()
		}
	}
	cmd := &exec.Cmd{
		Path: s.argv[0], Args: s.argv, Env: s.env, Dir: s.dir,
		Stdin: inR, Stdout: outW, Stderr: errW,
		SysProcAttr: &syscall.SysProcAttr{
			Setsid:     true,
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
		closeAll()
		return nil, err
	}
	inR.Close()
	outW.Close()
	errW.Close()
	pid := cmd.Process.Pid
	kill := func() { syscall.Kill(-pid, syscall.SIGKILL) }
	if !s.machine {
		if _, err := confirmHardened(pid); err != nil {
			kill()
			<-done
			inW.Close()
			outR.Close()
			errR.Close()
			return nil, fmt.Errorf("command not started: %w", err)
		}
	}
	return &execProc{
		stdin: inW, stdout: outR, stderr: errR, kill: kill,
		wait: func() int32 {
			st := <-done
			switch {
			case st.Exited():
				return int32(st.ExitStatus())
			case st.Signaled():
				return 128 + int32(st.Signal())
			}
			return -1
		},
	}, nil
}
