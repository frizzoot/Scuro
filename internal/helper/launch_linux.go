package helper

import (
	"os"
	"os/exec"
	"syscall"

	"scuro/internal/sandbox"
)

// qemuCommand prepares the Linux process, keeping cgroup placement and
// credential setup together. The caller owns all files through Start.
func (s *Server) qemuCommand(argv []string, r *running, uid int, stderr, vsockDev, cgf *os.File, spec *sandbox.Spec) (*exec.Cmd, error) {
	cmd := &exec.Cmd{
		Path:   argv[0],
		Args:   argv,
		Env:    []string{},
		Dir:    r.runDir,
		Stderr: stderr,
		// The first extra file becomes descriptor 3, which is vm.VsockFD.
		ExtraFiles: []*os.File{vsockDev},
		SysProcAttr: &syscall.SysProcAttr{
			Credential:  &syscall.Credential{Uid: uint32(uid), Gid: uint32(uid), Groups: []uint32{uint32(s.cfg.KVMGid)}},
			Setsid:      true,
			Pdeathsig:   syscall.SIGKILL,
			UseCgroupFD: true,
			CgroupFD:    int(cgf.Fd()),
		},
	}
	if spec != nil {
		// The launcher starts as root in new namespaces, builds QEMU's
		// root, then drops to the VM uid itself before exec'ing QEMU.
		spec.Argv = argv
		sc, err := sandbox.Command(spec)
		if err != nil {
			return nil, err
		}
		cmd.Path, cmd.Args = sc.Path, sc.Args
		cmd.SysProcAttr.Credential = nil
		cmd.SysProcAttr.Cloneflags = sc.SysProcAttr.Cloneflags
	}
	return cmd, nil
}
