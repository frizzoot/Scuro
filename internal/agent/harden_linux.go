package agent

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// Workload privilege hardening.
//
// The workload already runs as an unprivileged user. On top of that it gets:
//   - no_new_privs: execve can never raise privileges again, so setuid-root
//     binaries and file capabilities in the image give it nothing;
//   - an empty capability bounding set and an empty inheritable set: even a
//     process that becomes uid 0 inside the guest cannot gain a capability
//     through execve.
//
// no_new_privs and capability sets are per-thread attributes that a forked
// child copies from the thread that forked it. The agent (PID 1) still needs
// its capabilities after the workload starts, so it drops them only on one
// locked OS thread, starts the workload from that thread, and then lets the
// thread exit. Go's os/exec forks from the calling thread, so the workload
// inherits the restricted state. There is no extra process or exec, so this
// costs nothing at run time.

const (
	prSetNoNewPrivs = 38 // PR_SET_NO_NEW_PRIVS
	prCapbsetDrop   = 24 // PR_CAPBSET_DROP

	linuxCapabilityVersion3 = 0x20080522
)

type capHeader struct {
	version uint32
	pid     int32
}

type capData struct {
	effective, permitted, inheritable uint32
}

// restrictThread sets no_new_privs and empties the bounding and inheritable
// capability sets of the calling OS thread. The caller must hold
// runtime.LockOSThread and must never unlock it.
func restrictThread() error {
	if _, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); e != 0 {
		return fmt.Errorf("set no_new_privs: %w", e)
	}
	last := lastCap()
	for c := 0; c <= last; c++ {
		_, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, prCapbsetDrop, uintptr(c), 0, 0, 0, 0)
		if e != 0 && e != syscall.EINVAL { // EINVAL: capability unknown to this kernel
			return fmt.Errorf("drop capability %d from bounding set: %w", c, e)
		}
	}
	// Clear the inheritable set; effective and permitted stay so the
	// child can still switch to the workload user before execve.
	hdr := capHeader{version: linuxCapabilityVersion3}
	var data [2]capData
	if _, _, e := syscall.RawSyscall(syscall.SYS_CAPGET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0); e != 0 {
		return fmt.Errorf("capget: %w", e)
	}
	data[0].inheritable, data[1].inheritable = 0, 0
	if _, _, e := syscall.RawSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0); e != 0 {
		return fmt.Errorf("capset: %w", e)
	}
	return nil
}

// lastCap is the highest capability number the running kernel knows.
func lastCap() int {
	if b, err := os.ReadFile("/proc/sys/kernel/cap_last_cap"); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n >= 0 && n < 64 {
			return n
		}
	}
	return 63 // unknown numbers fail with EINVAL, which is ignored
}

// startRestricted runs start on a fresh locked OS thread whose privileges
// were restricted first, so any process start forks inherit them. The thread
// is never unlocked: when the goroutine ends the Go runtime terminates it,
// and its reduced privileges go with it instead of leaking to other goroutines.
func startRestricted(start func() error) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // deliberately never unlocked
		if err := restrictThread(); err != nil {
			errc <- fmt.Errorf("harden workload: %w", err)
			return
		}
		errc <- start()
	}()
	return <-errc
}

// HardeningStatus reads the privilege fields of a process from /proc, for the
// console log, so a run shows that the workload really is restricted.
func HardeningStatus(pid int) (string, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return "", err
	}
	want := []string{"NoNewPrivs", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "Uid", "Gid"}
	got := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok {
			got[k] = strings.TrimSpace(v)
		}
	}
	var out []string
	for _, k := range want {
		v, ok := got[k]
		if !ok {
			return "", errors.New("missing " + k + " in /proc status")
		}
		if k == "Uid" || k == "Gid" {
			ids := strings.Fields(v)
			if len(ids) != 4 {
				return "", errors.New("malformed " + k + " in /proc status")
			}
			v = strings.Join(ids, ",")
		}
		out = append(out, k+"="+v)
	}
	return strings.Join(out, " "), nil
}

// confirmHardened reads the state of a process that was just started and fails
// unless it is as restricted as it must be. A process that is gone already
// passes: there is nothing left to restrict.
func confirmHardened(pid int) (string, error) {
	st, err := HardeningStatus(pid)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
		return "it has ended already", nil
	}
	if err != nil {
		return "", fmt.Errorf("cannot check the hardening of the workload: %w", err)
	}
	return st, checkHardened(st)
}

// checkHardened fails unless a HardeningStatus line shows no_new_privs and no
// capabilities in any set.
func checkHardened(status string) error {
	for _, f := range strings.Fields(status) {
		k, v, _ := strings.Cut(f, "=")
		ok := true
		switch k {
		case "NoNewPrivs":
			ok = v == "1"
		case "Uid", "Gid":
			ids := strings.Split(v, ",")
			ok = len(ids) == 4
			for _, id := range ids {
				n, err := strconv.ParseUint(id, 10, 32)
				ok = ok && err == nil && n > 0 && n < 1<<32-1
			}
		default:
			n, err := strconv.ParseUint(v, 16, 64)
			ok = err == nil && n == 0
		}
		if !ok {
			return fmt.Errorf("workload hardening did not take effect (%s). Refusing to run it", status)
		}
	}
	return nil
}
