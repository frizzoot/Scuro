package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

const (
	prSetPdeathsig  = 1  // PR_SET_PDEATHSIG
	prCapbsetDrop   = 24 // PR_CAPBSET_DROP
	prSetNoNewPrivs = 38 // PR_SET_NO_NEW_PRIVS
)

// Cloneflags are the namespaces QEMU gets. They are clone flags on the
// launcher, so the helper itself never calls unshare and keeps working
// without RestrictNamespaces (see packaging/systemd/scuro-helper.service).
//
// The network namespace is empty: QEMU has no network card, and in its own
// namespace it also has no host interface, address or route to open a socket
// on. The vsock device of the guest is not a network interface, but it belongs
// to the namespace of the process that opens it, so the helper opens it and
// QEMU inherits the descriptor. The unix sockets live on the filesystem.
const Cloneflags = syscall.CLONE_NEWNS | syscall.CLONE_NEWPID | syscall.CLONE_NEWIPC | syscall.CLONE_NEWNET

// Command returns the launcher command for s. The caller adds stdio, the
// working directory, the cgroup and Pdeathsig, and starts it as root.
func Command(s *Spec) (*exec.Cmd, error) {
	arg, err := s.Encode()
	if err != nil {
		return nil, err
	}
	return &exec.Cmd{
		// /proc/self/exe is the running helper binary, even if the file on
		// disk has been replaced since it started.
		Path:        "/proc/self/exe",
		Args:        []string{"scuro-qemu-sandbox", Arg, arg},
		Env:         []string{},
		SysProcAttr: &syscall.SysProcAttr{Cloneflags: Cloneflags},
	}, nil
}

// Main is the launcher. It never returns: it either execs QEMU or exits
// with an error on stderr (the VM's qemu.log).
func Main(arg string) {
	// Capabilities, no_new_privs and the parent-death signal are per
	// thread; QEMU is exec'd from this one.
	runtime.LockOSThread()
	err := run(arg)
	fmt.Fprintln(os.Stderr, "scuro sandbox:", strings.TrimPrefix(err.Error(), "sandbox: "))
	os.Exit(126)
}

func run(arg string) error {
	s, err := Decode(arg)
	if err != nil {
		return err
	}
	if os.Getpid() != 1 {
		return fmt.Errorf("must start as PID 1 of a new PID namespace (got pid %d)", os.Getpid())
	}
	ops, err := plan(s, osHost{})
	if err != nil {
		return err
	}
	// Nothing done here may leak back to the host's mount namespace.
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make mounts private: %w", err)
	}
	if err := syscall.Mount("tmpfs", s.Root, "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, "mode=0755,size=1m,nr_inodes=1024"); err != nil {
		return fmt.Errorf("mount root tmpfs: %w", err)
	}
	for _, o := range ops {
		if err := apply(s.Root, o); err != nil {
			return err
		}
	}
	if err := syscall.Mount("", s.Root, "", syscall.MS_REMOUNT|syscall.MS_RDONLY|syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("make root read-only: %w", err)
	}
	// pivot_root, then detach the old root: unlike a plain chroot, the
	// host filesystem is then gone from this mount namespace.
	if err := syscall.Chdir(s.Root); err != nil {
		return err
	}
	if err := syscall.PivotRoot(".", "."); err != nil {
		return fmt.Errorf("pivot_root: %w", err)
	}
	if err := syscall.Unmount(".", syscall.MNT_DETACH); err != nil {
		return fmt.Errorf("detach old root: %w", err)
	}
	if err := syscall.Chdir("/"); err != nil {
		return err
	}
	if err := dropPrivileges(s); err != nil {
		return err
	}
	return syscall.Exec(s.Argv[0], s.Argv, []string{})
}

// dropPrivileges sets no_new_privs, empties the capability bounding set and
// switches to the VM's uid, gid and groups. Switching away from uid 0 clears
// the permitted, effective and ambient sets.
func dropPrivileges(s *Spec) error {
	if _, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); e != 0 {
		return fmt.Errorf("set no_new_privs: %w", e)
	}
	for c := 0; c < 64; c++ {
		if _, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, prCapbsetDrop, uintptr(c), 0, 0, 0, 0); e != 0 && e != syscall.EINVAL {
			return fmt.Errorf("drop capability %d: %w", c, e)
		}
	}
	if err := syscall.Setgroups(s.Groups); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setresgid(s.GID, s.GID, s.GID); err != nil {
		return fmt.Errorf("setresgid: %w", err)
	}
	if err := syscall.Setresuid(s.UID, s.UID, s.UID); err != nil {
		return fmt.Errorf("setresuid: %w", err)
	}
	// The uid change cleared the parent-death signal the helper set.
	if _, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetPdeathsig, uintptr(syscall.SIGKILL), 0, 0, 0, 0); e != 0 {
		return fmt.Errorf("set parent-death signal: %w", e)
	}
	return nil
}

func apply(root string, o op) error {
	dst := filepath.Join(root, o.dst)
	var err error
	switch o.kind {
	case opMkdir:
		err = os.Mkdir(dst, 0o755)
	case opTouch:
		var f *os.File
		f, err = os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err == nil {
			err = f.Close()
		}
	case opSymlink:
		err = os.Symlink(o.src, dst)
	case opBind:
		if err = syscall.Mount(o.src, dst, "", syscall.MS_BIND, ""); err != nil {
			break
		}
		// A bind mount takes its flags from the source until remounted.
		err = syscall.Mount("", dst, "", syscall.MS_BIND|syscall.MS_REMOUNT|flags(o), "")
	case opMount:
		err = syscall.Mount(o.fstype, dst, o.fstype, flags(o), o.data)
	}
	if err != nil {
		return fmt.Errorf("sandbox step %s %s: %w", o.src, o.dst, err)
	}
	return nil
}

func flags(o op) uintptr {
	f := uintptr(syscall.MS_NOSUID)
	if o.ro {
		f |= syscall.MS_RDONLY
	}
	if o.nodev {
		f |= syscall.MS_NODEV
	}
	if o.noexec {
		f |= syscall.MS_NOEXEC
	}
	return f
}

type osHost struct{}

func (osHost) kind(p string) (string, string) {
	fi, err := os.Lstat(p)
	if err != nil {
		return "", ""
	}
	switch m := fi.Mode(); {
	case m&os.ModeSymlink != 0:
		t, err := os.Readlink(p)
		if err != nil {
			return "", ""
		}
		return "link", t
	case m.IsDir():
		return "dir", ""
	case m.IsRegular():
		return "file", ""
	case m&os.ModeDevice != 0:
		return "dev", ""
	}
	return "", ""
}
