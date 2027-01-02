package helper

import (
	"os/exec"
	"syscall"

	"scuro/internal/sandbox"
)

// confine prepares a program that belongs to one VM: its account, its cgroup and,
// with a spec, its sandbox. The program ends with the helper.
func confine(cmd *exec.Cmd, account *syscall.Credential, cgroup int, spec *sandbox.Spec) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential:  account,
		Setsid:      true,
		Pdeathsig:   syscall.SIGKILL,
		UseCgroupFD: true,
		CgroupFD:    cgroup,
	}
	if spec == nil {
		return nil
	}
	// The launcher starts as root in new namespaces, builds the root of the
	// program, then drops to the VM uid itself before exec'ing it.
	spec.Argv = cmd.Args
	sc, err := sandbox.Command(spec)
	if err != nil {
		return err
	}
	cmd.Path, cmd.Args = sc.Path, sc.Args
	cmd.SysProcAttr.Credential = nil
	cmd.SysProcAttr.Cloneflags = sc.SysProcAttr.Cloneflags
	return nil
}
