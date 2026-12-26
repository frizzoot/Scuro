package cli

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

// The import launcher can confine qemu-img with Landlock, which needs no
// privilege: the tool may read the disk being imported, write the staged raw
// copy and read its own program files, and nothing else. A disk that names
// another file (a qcow2 external data file, a backing file, a VMDK extent) then
// fails to open instead of copying a host file into the signed image. It also
// blocks TCP, so a disk cannot make qemu-img connect anywhere.
//
// This is a second line behind the checks of the disk's own report (see
// import_safe.go): the report is made by the tool that parses the file, and a
// feature the checks do not know of must not be able to read anything else.

const (
	sysLandlockCreateRuleset = 444
	sysLandlockAddRule       = 445
	sysLandlockRestrictSelf  = 446

	landlockCreateRulesetVersion = 1 << 0
	landlockRulePathBeneath      = 1

	llExecute    = 1 << 0
	llWriteFile  = 1 << 1
	llReadFile   = 1 << 2
	llReadDir    = 1 << 3
	llRemoveDir  = 1 << 4
	llRemoveFile = 1 << 5
	llMakeChar   = 1 << 6
	llMakeDir    = 1 << 7
	llMakeReg    = 1 << 8
	llMakeSock   = 1 << 9
	llMakeFifo   = 1 << 10
	llMakeBlock  = 1 << 11
	llMakeSym    = 1 << 12
	llRefer      = 1 << 13
	llTruncate   = 1 << 14
	llIoctlDev   = 1 << 15

	llNetBindTCP    = 1 << 0
	llNetConnectTCP = 1 << 1

	prSetNoNewPrivs = 38
	oPath           = 0x200000 // O_PATH, which package syscall does not name
)

// importSandboxAvailable reports whether this kernel can run the launcher's
// file sandbox.
func importSandboxAvailable() bool { return landlockABI() >= 1 }

// importSandboxNet reports whether the sandbox also stops TCP connections:
// Landlock handles TCP from ABI 4 (Linux 6.7).
func importSandboxNet() bool { return landlockABI() >= 4 }

func landlockABI() int {
	v, _, errno := syscall.Syscall(sysLandlockCreateRuleset, 0, 0, landlockCreateRulesetVersion)
	if errno != 0 {
		return 0
	}
	return int(v)
}

// landlockRule allows access to the file or directory at path and below it.
type landlockRule struct {
	path   string
	access uint64
}

// Access rights, by the part of the file system they are given for.
const (
	llReadAccess  = llReadFile | llReadDir | llExecute
	llWriteAccess = llReadFile | llWriteFile | llTruncate
)

// importSandboxSystem are the places a tool's programs and libraries are read
// from. None of them holds a user's files.
var importSandboxSystem = []string{
	"/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/ld.so.cache", "/etc/gnutls",
	"/dev/urandom", "/dev/zero",
	"/proc/self", "/proc/sys/vm", "/sys/devices/system/cpu", "/sys/devices/system/node",
}

// landlockRestrict confines the calling thread, and what it executes next, to
// rules. The thread must be locked to its OS thread: Landlock applies to one
// thread, not to the process.
func landlockRestrict(rules []landlockRule) error {
	abi := landlockABI()
	if abi < 1 {
		return errors.New("this kernel has no Landlock")
	}
	handled := uint64(llExecute | llWriteFile | llReadFile | llReadDir | llRemoveDir | llRemoveFile |
		llMakeChar | llMakeDir | llMakeReg | llMakeSock | llMakeFifo | llMakeBlock | llMakeSym)
	if abi >= 2 {
		handled |= llRefer
	}
	if abi >= 3 {
		handled |= llTruncate
	}
	if abi >= 5 {
		handled |= llIoctlDev
	}
	// struct landlock_ruleset_attr: handled_access_fs, then (ABI 4) handled_access_net.
	attr := make([]byte, 16)
	binary.NativeEndian.PutUint64(attr, handled)
	size := 8
	if abi >= 4 {
		binary.NativeEndian.PutUint64(attr[8:], llNetBindTCP|llNetConnectTCP)
		size = 16
	}
	fd, _, errno := syscall.Syscall(sysLandlockCreateRuleset, uintptr(unsafe.Pointer(&attr[0])), uintptr(size), 0)
	if errno != 0 {
		return fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	defer syscall.Close(int(fd))
	for _, r := range rules {
		p, err := syscall.BytePtrFromString(r.path)
		if err != nil {
			return err
		}
		pfd, _, errno := syscall.Syscall6(syscall.SYS_OPENAT, ^uintptr(99), uintptr(unsafe.Pointer(p)), oPath|syscall.O_CLOEXEC, 0, 0, 0)
		if errno == syscall.ENOENT || errno == syscall.ENOTDIR {
			continue // a system path this host does not have
		}
		if errno != 0 {
			return fmt.Errorf("%s: %w", r.path, errno)
		}
		// A file takes only the rights that apply to files.
		access := r.access & handled
		var st syscall.Stat_t
		if err := syscall.Fstat(int(pfd), &st); err != nil {
			syscall.Close(int(pfd))
			return fmt.Errorf("%s: %w", r.path, err)
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			access &= llExecute | llWriteFile | llReadFile | llTruncate | llIoctlDev
		}
		// struct landlock_path_beneath_attr is packed: allowed_access, parent_fd.
		rule := make([]byte, 12)
		binary.NativeEndian.PutUint64(rule, access)
		binary.NativeEndian.PutUint32(rule[8:], uint32(pfd))
		_, _, errno = syscall.Syscall6(sysLandlockAddRule, fd, landlockRulePathBeneath, uintptr(unsafe.Pointer(&rule[0])), 0, 0, 0)
		syscall.Close(int(pfd))
		if errno != 0 {
			return fmt.Errorf("landlock_add_rule %s: %w", r.path, errno)
		}
	}
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("no_new_privs: %w", errno)
	}
	if _, _, errno := syscall.Syscall(sysLandlockRestrictSelf, fd, 0, 0); errno != 0 {
		return fmt.Errorf("landlock_restrict_self: %w", errno)
	}
	return nil
}

// importSandboxRules is the full rule set of one launch: the system read
// paths, then the files named with -ro and -rw.
func importSandboxRules(ro, rw []string) []landlockRule {
	var rules []landlockRule
	for _, p := range importSandboxSystem {
		rules = append(rules, landlockRule{p, llReadAccess})
	}
	// qemu-img opens /dev/null for a probe of file locks.
	rules = append(rules, landlockRule{"/dev/null", llWriteAccess})
	for _, p := range ro {
		rules = append(rules, landlockRule{p, llReadFile})
	}
	for _, p := range rw {
		rules = append(rules, landlockRule{p, llWriteAccess})
	}
	return rules
}
