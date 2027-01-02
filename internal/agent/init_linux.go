package agent

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// Logf writes to the console, which the host captures to a file.
func Logf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "scuro-agent: "+format+"\n", a...)
}

type mount struct {
	src, dst, fstype string
	flags            uintptr
	data             string
}

const nosuidNodevNoexec = syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC

var baseMounts = []mount{
	{"proc", "/proc", "proc", nosuidNodevNoexec, "hidepid=invisible"},
	{"sysfs", "/sys", "sysfs", nosuidNodevNoexec | syscall.MS_RDONLY, ""},
	{"devtmpfs", "/dev", "devtmpfs", syscall.MS_NOSUID | syscall.MS_NOEXEC, "mode=0755"},
	{"devpts", "/dev/pts", "devpts", syscall.MS_NOSUID | syscall.MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0620,gid=5"},
	{"tmpfs", "/dev/shm", "tmpfs", nosuidNodevNoexec, "mode=1777"},
	{"tmpfs", "/run", "tmpfs", nosuidNodevNoexec, "mode=0755"},
	{"tmpfs", "/tmp", "tmpfs", nosuidNodevNoexec, "mode=1777"},
}

// MountBase mounts the pseudo-filesystems. The root is read-only verity;
// these targets must exist in the image.
func MountBase() error {
	for _, m := range baseMounts {
		// /dev/pts and /dev/shm live on the fresh devtmpfs; the rest are
		// directories in the read-only image.
		if strings.HasPrefix(m.dst, "/dev/") {
			os.MkdirAll(m.dst, 0o755)
		}
		if err := syscall.Mount(m.src, m.dst, m.fstype, m.flags, m.data); err != nil && !errors.Is(err, syscall.EBUSY) {
			return fmt.Errorf("mount %s: %w", m.dst, err)
		}
	}
	return nil
}

// LoopbackUp sets IFF_UP on lo; the kernel then assigns 127.0.0.1 and ::1.
// There is no other interface in the guest.
func LoopbackUp() error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	var ifr struct {
		name  [16]byte
		flags uint16
		_     [22]byte
	}
	copy(ifr.name[:], "lo")
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCGIFFLAGS, uintptr(unsafe.Pointer(&ifr))); e != 0 {
		return e
	}
	ifr.flags |= syscall.IFF_UP
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCSIFFLAGS, uintptr(unsafe.Pointer(&ifr))); e != 0 {
		return e
	}
	return nil
}

// LoadModules loads .ko files in order with finit_module. With module
// signature enforcement in the guest kernel, unsigned modules fail here.
// params holds load-time options per module, keyed by file name without ".ko".
func LoadModules(paths []string, params map[string]string) error {
	for _, p := range paths {
		Logf("loading module %s", filepath.Base(p))
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		arg := append([]byte(params[strings.TrimSuffix(filepath.Base(p), ".ko")]), 0)
		_, _, e := syscall.Syscall(sysFinitModule, f.Fd(), uintptr(unsafe.Pointer(&arg[0])), 0)
		f.Close()
		if e != 0 && e != syscall.EEXIST {
			return fmt.Errorf("finit_module %s: %w", p, e)
		}
	}
	return nil
}

// DisableModules stops any further module loading until the guest powers off
// (kernel.modules_disabled=1), so a workload that gains root cannot load code into
// the kernel. A kernel built without module support has no such switch.
func DisableModules() error {
	err := os.WriteFile("/proc/sys/kernel/modules_disabled", []byte("1\n"), 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// NvidiaNodes creates the device nodes nvidia-modprobe would: nvidiactl,
// one node per GPU, and the UVM nodes, using majors from /proc/devices.
func NvidiaNodes() error {
	majors, err := procDevices()
	if err != nil {
		return err
	}
	mk := func(path string, major, minor uint32) error {
		dev := int((major << 8) | (minor & 0xff) | ((minor &^ 0xff) << 12))
		err := syscall.Mknod(path, syscall.S_IFCHR|0o666, dev)
		if err == nil {
			// mknod applies the umask (022 for PID 1); workloads run unprivileged.
			err = os.Chmod(path, 0o666)
		}
		if err != nil && !errors.Is(err, syscall.EEXIST) {
			return fmt.Errorf("mknod %s: %w", path, err)
		}
		return nil
	}
	nv, ok := majors["nvidia-frontend"]
	if !ok {
		nv, ok = majors["nvidia"]
	}
	if !ok {
		return errors.New("nvidia driver not loaded")
	}
	if err := mk("/dev/nvidiactl", nv, 255); err != nil {
		return err
	}
	gpus, _ := filepath.Glob("/proc/driver/nvidia/gpus/*")
	for i := range gpus {
		if err := mk("/dev/nvidia"+strconv.Itoa(i), nv, uint32(i)); err != nil {
			return err
		}
	}
	if uvm, ok := majors["nvidia-uvm"]; ok {
		if err := mk("/dev/nvidia-uvm", uvm, 0); err != nil {
			return err
		}
		if err := mk("/dev/nvidia-uvm-tools", uvm, 1); err != nil {
			return err
		}
	}
	return nil
}

func procDevices() (map[string]uint32, error) {
	f, err := os.Open("/proc/devices")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]uint32{}
	s := bufio.NewScanner(f)
	for s.Scan() {
		if s.Text() == "Block devices:" {
			break
		}
		fs := strings.Fields(s.Text())
		if len(fs) == 2 {
			if n, err := strconv.ParseUint(fs[0], 10, 32); err == nil {
				out[fs[1]] = uint32(n)
			}
		}
	}
	return out, s.Err()
}

// FindBySerial returns /dev/<name> for the virtio disk with this serial.
func FindBySerial(serial string) (string, error) {
	ents, err := filepath.Glob("/sys/block/vd*/serial")
	if err != nil {
		return "", err
	}
	for _, p := range ents {
		b, err := os.ReadFile(p)
		if err == nil && strings.TrimSpace(string(b)) == serial {
			return "/dev/" + filepath.Base(filepath.Dir(p)), nil
		}
	}
	return "", os.ErrNotExist
}

// MountScratch formats the scratch disk (it is fresh on every boot) and
// mounts it at /scratch, writable by the workload user only. Unless the host
// asked for plain (scuro.scratch=plain), the disk is first wrapped in
// dm-crypt with a fresh random key that never leaves guest memory; if that
// fails, the workload does not start.
func MountScratch(uid, gid int) error {
	disk, err := FindBySerial("scuro-scratch")
	if err != nil {
		return nil // no scratch disk configured
	}
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return err
	}
	dev := disk
	mode := ParseScratchMode(string(cmdline))
	if mode == ScratchEncrypt {
		if dev, err = openCrypt(disk); err != nil {
			return fmt.Errorf("scratch encryption: %w", err)
		}
	}
	if err := makeScratchExt4(dev, uid, gid); err != nil {
		return fmt.Errorf("mkfs scratch: %w", err)
	}
	if err := mountScratch(dev, "/scratch"); err != nil {
		return err
	}
	if mode == ScratchEncrypt {
		logCryptoDriver()
	} else {
		Logf("scratch: NOT encrypted (policy or host opt-out); data reaches the host disk in plain text")
	}
	return nil
}

// mountScratch mounts a freshly formatted scratch disk. The next start formats
// it again, so nothing on it has to survive a power failure: it needs no write
// barriers.
func mountScratch(dev, dir string) error {
	return syscall.Mount(dev, dir, "ext4", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOATIME, "noinit_itable,barrier=0")
}

// MountVolumes mounts the data volumes named on the kernel command line. The
// kernel has already built their dm-verity devices; a missing or failing one is
// fatal, so a workload never starts without the data its policy asked for.
func MountVolumes() error {
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return err
	}
	vols, err := ParseVolumes(string(cmdline))
	if err != nil {
		return err
	}
	for _, v := range vols {
		if v.Mount == DriverMount {
			continue // MountDriver, earlier
		}
		dev, err := findDM("vol-" + v.Name)
		if err != nil {
			return fmt.Errorf("volume %s: %w", v.Name, err)
		}
		flags := uintptr(syscall.MS_RDONLY | nosuidNodevNoexec)
		if err := syscall.Mount(dev, v.Mount, "erofs", flags, ""); err != nil {
			return fmt.Errorf("mount volume %s at %s: %w", v.Name, v.Mount, err)
		}
		Logf("mounted volume %s at %s", v.Name, v.Mount)
	}
	return nil
}

// findDM returns /dev/dm-N for the device-mapper device with this name.
func findDM(name string) (string, error) {
	ents, err := filepath.Glob("/sys/block/dm-*/dm/name")
	if err != nil {
		return "", err
	}
	for _, p := range ents {
		b, err := os.ReadFile(p)
		if err == nil && strings.TrimSpace(string(b)) == name {
			return "/dev/" + filepath.Base(filepath.Dir(filepath.Dir(p))), nil
		}
	}
	return "", os.ErrNotExist
}

// children maps the processes the agent started to whoever waits for them.
// PID 1 collects every process, so os/exec's Wait cannot be used: children
// start with startChild and their status arrives on its channel. Most exited
// processes are orphans that nobody waits for; those are forgotten at once,
// because a machine makes any number of them over its life.
var children = childTable{waiting: map[int]chan syscall.WaitStatus{}, early: map[int]syscall.WaitStatus{}}

type childTable struct {
	mu       sync.Mutex
	waiting  map[int]chan syscall.WaitStatus
	starting int
	// early holds what was collected while a start is under way, because a
	// child can end before its pid is known here. It is empty otherwise.
	early map[int]syscall.WaitStatus
}

// startChild runs start, which starts cmd, and returns the channel that gets
// cmd's exit status.
func startChild(cmd *exec.Cmd, start func() error) (<-chan syscall.WaitStatus, error) {
	children.mu.Lock()
	children.starting++
	children.mu.Unlock()
	err := start()
	children.mu.Lock()
	defer children.mu.Unlock()
	defer func() {
		if children.starting--; children.starting == 0 {
			clear(children.early)
		}
	}()
	if err != nil {
		return nil, err
	}
	pid := cmd.Process.Pid
	ch := make(chan syscall.WaitStatus, 1)
	// Ask the kernel first: a status in early can also be that of an older
	// process with the same number.
	var ws syscall.WaitStatus
	switch got, err := wait4(pid, &ws); {
	case got == pid:
		ch <- ws
	case err == nil:
		children.waiting[pid] = ch
	default:
		ws, ok := children.early[pid]
		if !ok {
			return nil, fmt.Errorf("process %d: %w", pid, err)
		}
		delete(children.early, pid)
		ch <- ws
	}
	return ch, nil
}

// collect takes one exited process from the kernel and hands its status to
// whoever waits for it. It returns false when there is none.
func (c *childTable) collect() bool {
	// The lock covers both steps: once collected, the number can belong to a
	// new child.
	c.mu.Lock()
	defer c.mu.Unlock()
	var ws syscall.WaitStatus
	pid, err := wait4(-1, &ws)
	if pid <= 0 || err != nil {
		return false
	}
	if ch, ok := c.waiting[pid]; ok {
		delete(c.waiting, pid)
		ch <- ws
	} else if c.starting > 0 {
		c.early[pid] = ws
	}
	return true
}

func wait4(pid int, ws *syscall.WaitStatus) (int, error) {
	for {
		got, err := syscall.Wait4(pid, ws, syscall.WNOHANG, nil)
		if err != syscall.EINTR {
			return got, err
		}
	}
}

// Reap runs forever, collecting every exited process.
func Reap() {
	sig := make(chan os.Signal, 16)
	signal.Notify(sig, syscall.SIGCHLD)
	for {
		for children.collect() {
		}
		<-sig
	}
}

// runChild starts cmd and waits for it through the reaper.
func runChild(cmd *exec.Cmd) error { return runChildFor(cmd, 0) }

// runChildFor is runChild for a program that must end within limit, or it is
// killed. Zero means no limit.
func runChildFor(cmd *exec.Cmd, limit time.Duration) error {
	done, err := startChild(cmd, cmd.Start)
	if err != nil {
		return err
	}
	var expired <-chan time.Time
	if limit > 0 {
		t := time.NewTimer(limit)
		defer t.Stop()
		expired = t.C
	}
	select {
	case st := <-done:
		if !st.Exited() || st.ExitStatus() != 0 {
			return fmt.Errorf("exit status %v", st)
		}
		return nil
	case <-expired:
		cmd.Process.Kill()
		<-done
		return fmt.Errorf("stopped after %v", limit)
	}
}

// StartWorkload launches the configured profile. Root-in-vault machines use
// startMachine; ordinary workloads run as their unprivileged user in a new
// session, with the proxy variables added, and returns a channel that
// receives its exit status. The workload also gets no_new_privs and empty
// bounding and inheritable capability sets (see harden_linux.go); the agent
// checks this in /proc and stops the workload if it did not take effect.
func StartWorkload(w *Workload) (<-chan syscall.WaitStatus, error) {
	if err := w.validate(); err != nil {
		return nil, err
	}
	if w.MachineRoot() {
		return startMachine(w)
	}
	dir := w.Dir
	if dir == "" {
		dir = "/"
	}
	env := append([]string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + dir}, ProxyEnv...)
	env = append(env, TrustEnv...)
	env = append(env, SecretEnv...)
	env = append(env, w.Env...)
	cmd := &exec.Cmd{
		Path: w.Argv[0], Args: w.Argv, Env: env, Dir: dir,
		Stdin: nil, Stdout: os.Stdout, Stderr: os.Stderr,
		SysProcAttr: &syscall.SysProcAttr{
			Setsid:     true,
			Credential: &syscall.Credential{Uid: uint32(w.UID), Gid: uint32(w.GID), Groups: []uint32{}},
		},
	}
	if shutdown.pending() {
		return nil, ErrShutdownRequested
	}
	ch, err := startChild(cmd, func() error { return startRestricted(cmd.Start) })
	if err != nil {
		return nil, err
	}
	pid := cmd.Process.Pid
	setExecContext(w, dir, w.Env)
	// A stop asked for while the workload was starting is carried out now.
	shutdown.started(pid)
	// Start returns after the workload's execve, so /proc shows its final state.
	st, err := confirmHardened(pid)
	if err != nil {
		syscall.Kill(pid, syscall.SIGKILL)
		<-ch
		return nil, err
	}
	Logf("workload hardened: %s", st)
	return ch, nil
}

// PowerOff syncs and turns the VM off. It does not return.
func PowerOff() {
	syscall.Kill(-1, syscall.SIGTERM)
	waitProcessesExit(2 * time.Second)
	syscall.Kill(-1, syscall.SIGKILL)
	syscall.Sync()
	syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF)
	for {
		time.Sleep(time.Hour)
	}
}

// waitProcessesExit waits up to limit for all other user processes to exit
// after SIGTERM, so that a clean shutdown does not always take the whole limit.
func waitProcessesExit(limit time.Duration) {
	deadline := time.Now().Add(limit)
	for {
		for children.collect() {
		}
		if !userProcessesRun("/proc") {
			return
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return
		}
		time.Sleep(min(25*time.Millisecond, rem))
	}
}

// userProcessesRun reports whether a process other than this one and the
// kernel's own threads runs. kill(-1, 0) cannot answer this for PID 1 of a
// machine, because it finds the kernel threads too. A list that cannot be read
// counts as running processes.
func userProcessesRun(proc string) bool {
	ents, err := os.ReadDir(proc)
	if err != nil {
		return true
	}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(proc, e.Name(), "stat"))
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			continue // it ended since the list was read
		}
		if err != nil || !endedOrKernel(string(b)) {
			return true
		}
	}
	return false
}

// endedOrKernel reads a /proc/PID/stat line. The name of the process, in
// parentheses, can hold any character.
func endedOrKernel(stat string) bool {
	const kernelThread = 0x00200000 // PF_KTHREAD
	f := strings.Fields(stat[strings.LastIndexByte(stat, ')')+1:])
	if len(f) < 7 {
		return false
	}
	flags, err := strconv.ParseUint(f[6], 10, 64)
	return f[0] == "Z" || f[0] == "X" || err == nil && flags&kernelThread != 0
}
