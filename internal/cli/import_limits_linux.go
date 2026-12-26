package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"unsafe"
)

// runImportTool is the launcher behind limitArgv: it limits CPU time, file
// size and address space, optionally confines the tool's file access, and then
// replaces itself with the tool.
//
//	--import-tool FSIZE [-sandbox] [-ro FILE]... [-rw FILE]... -- PROGRAM ARGS...
func runImportTool(args []string) int {
	if len(args) < 3 {
		return 2
	}
	fsize, err := strconv.ParseUint(args[0], 10, 64)
	if err != nil {
		return 2
	}
	var sandbox bool
	var ro, rw []string
	i := 1
parse:
	for ; i < len(args); i++ {
		switch args[i] {
		case "-sandbox":
			sandbox = true
		case "-ro", "-rw":
			if i+1 >= len(args) {
				return 2
			}
			if args[i] == "-ro" {
				ro = append(ro, args[i+1])
			} else {
				rw = append(rw, args[i+1])
			}
			i++
		case "--":
			i++
			break parse
		default:
			return 2
		}
	}
	if i >= len(args) {
		return 2
	}
	prog := args[i:]
	path, err := syscall.BytePtrFromString(prog[0])
	if err != nil {
		return 2
	}
	argv, err := syscall.SlicePtrFromStrings(prog)
	if err != nil {
		return 2
	}
	env, err := syscall.SlicePtrFromStrings(os.Environ())
	if err != nil {
		return 2
	}
	for _, l := range []struct {
		resource int
		max      uint64
	}{{syscall.RLIMIT_CPU, 7200}, {syscall.RLIMIT_FSIZE, fsize}} {
		if l.max != 0 {
			if err := applyImportLimit(l.resource, l.max); err != nil {
				fmt.Fprintln(os.Stderr, "cannot limit disk import:", err)
				return 126
			}
		}
	}
	// Landlock confines one thread, and execve keeps it, so everything from
	// here to the exec must stay on this thread.
	runtime.LockOSThread()
	if sandbox {
		rules := importSandboxRules(ro, rw)
		// The tool's own directory, for a tool that is not under /usr.
		if real, err := filepath.EvalSymlinks(prog[0]); err == nil {
			rules = append(rules, landlockRule{filepath.Dir(real), llReadAccess})
		}
		if err := landlockRestrict(rules); err != nil {
			fmt.Fprintln(os.Stderr, "cannot confine disk import:", err)
			return 126
		}
	}
	// Prepare all memory before setting RLIMIT_AS. syscall.Exec would
	// allocate again while building argv and envp, so call execve directly.
	failure := []byte("disk import launcher: execve failed\n")
	if err := applyImportLimit(syscall.RLIMIT_AS, 8<<30); err != nil {
		fmt.Fprintln(os.Stderr, "cannot limit disk import address space:", err)
		return 126
	}
	syscall.RawSyscall(syscall.SYS_EXECVE, uintptr(unsafe.Pointer(path)),
		uintptr(unsafe.Pointer(&argv[0])), uintptr(unsafe.Pointer(&env[0])))
	runtime.KeepAlive(argv)
	runtime.KeepAlive(env)
	syscall.RawSyscall(syscall.SYS_WRITE, 2, uintptr(unsafe.Pointer(&failure[0])), uintptr(len(failure)))
	syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 126, 0, 0)
	return 126
}

func applyImportLimit(resource int, max uint64) error {
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(resource, &limit); err != nil {
		return err
	}
	limit.Cur = min(limit.Cur, max)
	limit.Max = min(limit.Max, max)
	return syscall.Setrlimit(resource, &limit)
}
