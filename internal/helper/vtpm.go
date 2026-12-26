package helper

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"scuro/internal/policy"
	"scuro/internal/sandbox"
)

// tpmPlan is what the helper decided about a VM's virtual TPM.
type tpmPlan struct {
	on       bool
	required bool
	why      string // when off although wanted: what was missing
}

// planTPM decides whether a VM gets a virtual TPM. On by default when the
// host has swtpm and the VM has a secure channel (the quote is checked over
// it); a policy can require it or opt out; the host can opt out for every VM
// whose policy does not require it.
func (s *Server) planTPM(p *policy.Policy, secure bool) (tpmPlan, error) {
	switch p.Boot.TPM {
	case policy.TPMOff:
		return tpmPlan{}, nil
	case "":
		if s.cfg.NoTPM {
			return tpmPlan{}, nil
		}
	}
	required := p.Boot.TPM == policy.TPMRequired
	fail := func(format string, a ...any) (tpmPlan, error) {
		why := fmt.Sprintf(format, a...)
		if required {
			return tpmPlan{}, fmt.Errorf("helper: this policy requires a virtual TPM, but %s", why)
		}
		return tpmPlan{why: why}, nil
	}
	if !secure {
		return fail("the VM has no secure channel, which attestation needs")
	}
	if s.cfg.Swtpm == "" {
		return fail("swtpm is not installed (package swtpm)")
	}
	if _, err := os.Stat(s.cfg.Swtpm); err != nil {
		return fail("swtpm is not installed (package swtpm): %v", err)
	}
	return tpmPlan{on: true, required: required}, nil
}

// startTPM starts this VM's swtpm, as the VM's uid, in the VM's cgroup (so
// stopping the VM stops it) and, when QEMU is sandboxed, in a sandbox of its
// own that sees only the VM's run directory. Its state lives in the run
// directory and is deleted with it: every boot gets a new TPM (except with persist, below). It returns
// the control socket's path as QEMU sees it.
//
// persist, when set, is a directory that already belongs to the VM's uid and
// keeps the TPM's state across boots: a vault's key is sealed to this very
// TPM, so the TPM has to be the same one next time.
func (s *Server) startTPM(r *running, uid int, cgfd int, stderr *os.File, persist string) (string, error) {
	state := filepath.Join(r.runDir, "tpm")
	if persist != "" {
		state = persist
	} else if err := mkdirOwned(state, uid); err != nil {
		return "", err
	}
	hostSock := filepath.Join(r.runDir, "swtpm.sock")
	inState, inSock := state, hostSock
	if s.cfg.SandboxQEMU {
		inState = filepath.Join(sandbox.RunDir, "tpm")
		if persist != "" {
			inState = filepath.Join(sandbox.VMDir, "tpm")
		}
		inSock = filepath.Join(sandbox.RunDir, "swtpm.sock")
	}
	argv := []string{s.cfg.Swtpm, "socket", "--tpm2",
		"--tpmstate", "dir=" + inState,
		"--ctrl", "type=unixio,path=" + inSock,
		// Exit when QEMU disconnects, so a VM never leaves a TPM behind.
		"--terminate"}
	cmd := &exec.Cmd{
		Path: argv[0], Args: argv, Env: []string{}, Dir: r.runDir, Stderr: stderr,
		SysProcAttr: &syscall.SysProcAttr{
			Credential:  &syscall.Credential{Uid: uint32(uid), Gid: uint32(uid)},
			Setsid:      true,
			Pdeathsig:   syscall.SIGKILL,
			UseCgroupFD: true,
			CgroupFD:    cgfd,
		},
	}
	if s.cfg.SandboxQEMU {
		spec := &sandbox.Spec{
			Root:  s.cfg.SandboxRoot,
			Binds: []sandbox.Bind{{Src: r.runDir, Dst: sandbox.RunDir, Writable: true, Dir: true}},
			UID:   uid, GID: uid,
			Argv: argv,
		}
		if persist != "" {
			spec.Binds = append(spec.Binds, sandbox.Bind{Src: persist, Dst: inState, Writable: true, Dir: true})
		}
		sc, err := sandbox.Command(spec)
		if err != nil {
			return "", err
		}
		cmd.Path, cmd.Args = sc.Path, sc.Args
		cmd.SysProcAttr.Credential = nil
		cmd.SysProcAttr.Cloneflags = sc.SysProcAttr.Cloneflags
	}
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("helper: starting swtpm: %w", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	// QEMU connects at start-up, so the socket must exist first.
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(hostSock); err == nil {
			return inSock, nil
		}
		select {
		case err := <-exited:
			return "", fmt.Errorf("helper: swtpm exited at start (see %s): %v", stderr.Name(), err)
		default:
		}
		if time.Now().After(deadline) {
			cmd.Process.Kill()
			return "", errors.New("helper: swtpm did not create its socket")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
