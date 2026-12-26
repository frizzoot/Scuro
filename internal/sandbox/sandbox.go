// Package sandbox confines QEMU before it starts.
//
// The helper starts QEMU through a short launcher: its own binary, run again
// with the "sandbox-exec" argument, in fresh mount, PID, IPC and network namespaces
// (clone flags, so nothing is unshared later). The launcher, still root,
// builds a tiny root filesystem on a tmpfs:
//
//	/usr, /bin, /lib...  the host's /usr, read-only (QEMU, its libraries and firmware)
//	/etc/ld.so.cache     read-only, so the dynamic loader finds the libraries
//	/dev                 null, zero, full, random, urandom, kvm, and only this
//	                     VM's /dev/vfio nodes
//	/proc                a new procfs for the new PID namespace, pid entries only
//	/sys                 read-only, and only for VMs with a GPU (VFIO reads it)
//	/vm/...              this VM's kernel, root image and volumes (read-only),
//	                     scratch disk and console log (read-write)
//	/run/vm              this VM's run directory (QMP socket)
//
// It then switches root to that tmpfs (pivot_root, and the old root is
// detached, so the host filesystem is no longer reachable from the
// namespace at all), makes the tmpfs read-only, drops every capability,
// switches to the VM's uid and execs QEMU. QEMU becomes PID 1 of its own
// PID namespace and cannot see or signal any other process.
//
// Nothing on the I/O path changes: disks are the same files (bind mounts
// are not a layer, cache=none and native AIO still go straight to the
// device), and VFIO maps the same GPU BARs. The cost is one extra exec of a
// small static binary at VM start.
package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"scuro/internal/strictjson"
)

// Arg is the argv[1] that makes the helper binary act as the launcher.
const Arg = "sandbox-exec"

// Paths inside the sandbox.
const (
	VMDir  = "/vm"     // per-VM files
	RunDir = "/run/vm" // per-VM run directory (sockets)
)

// Bind maps one host path into the sandbox.
type Bind struct {
	Src      string // absolute host path
	Dst      string // absolute path inside the sandbox
	Writable bool
	Dir      bool // Src is a directory (else a file)
}

// Spec is everything the launcher needs. The helper builds it; the
// launcher trusts it (it comes from its root parent on the command line)
// but still validates it, so a mistake fails closed.
type Spec struct {
	// Root is an empty, root-owned host directory. The launcher mounts the
	// sandbox tmpfs on it inside its own mount namespace, so every VM can
	// use the same directory.
	Root    string
	Binds   []Bind
	Devices []string // host device nodes, bound at the same path
	Sysfs   bool     // mount a read-only /sys (VFIO needs it)
	UID     int
	GID     int
	Groups  []int
	Argv    []string // QEMU argv; argv[0] must be under /usr
}

// baseDevices are bound into every sandbox if the host has them.
var baseDevices = []string{"/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom"}

// libDirs are the top-level directories that merged-/usr systems turn into
// symlinks into /usr. The launcher copies a symlink, or binds a real
// directory read-only.
var libDirs = []string{"/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32"}

// Encode returns the launcher's argument.
func (s *Spec) Encode() (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	b, err := json.Marshal(s)
	return string(b), err
}

// Decode parses and validates the launcher's argument.
func Decode(arg string) (*Spec, error) {
	var s Spec
	if err := strictjson.Unmarshal([]byte(arg), &s); err != nil {
		return nil, fmt.Errorf("sandbox: bad spec: %w", err)
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

// Validate checks that the spec only places files where the sandbox layout
// expects them: VM files under /vm and /run/vm, devices under /dev, and
// QEMU itself under the read-only /usr.
func (s *Spec) Validate() error {
	var errs []error
	if !cleanAbs(s.Root) || s.Root == "/" {
		errs = append(errs, fmt.Errorf("sandbox: root %q must be a clean absolute directory other than /", s.Root))
	}
	if s.UID <= 0 || s.GID <= 0 {
		errs = append(errs, errors.New("sandbox: QEMU must not run as root"))
	}
	for _, g := range s.Groups {
		if g <= 0 {
			errs = append(errs, errors.New("sandbox: QEMU must not keep the root group"))
		}
	}
	if len(s.Argv) == 0 || !cleanAbs(s.Argv[0]) || !strings.HasPrefix(s.Argv[0], "/usr/") {
		errs = append(errs, errors.New("sandbox: QEMU must be an absolute path under /usr"))
	}
	seen := map[string]bool{}
	for _, b := range s.Binds {
		if !cleanAbs(b.Src) || !cleanAbs(b.Dst) {
			errs = append(errs, fmt.Errorf("sandbox: bind %q -> %q: paths must be clean and absolute", b.Src, b.Dst))
			continue
		}
		if !under(b.Dst, VMDir) && b.Dst != RunDir {
			errs = append(errs, fmt.Errorf("sandbox: bind target %q must be under %s or be %s", b.Dst, VMDir, RunDir))
		}
		if seen[b.Dst] {
			errs = append(errs, fmt.Errorf("sandbox: bind target %q used twice", b.Dst))
		}
		seen[b.Dst] = true
	}
	for _, d := range s.Devices {
		if !cleanAbs(d) || !under(d, "/dev") {
			errs = append(errs, fmt.Errorf("sandbox: device %q must be a clean path under /dev", d))
		}
	}
	return errors.Join(errs...)
}

func cleanAbs(p string) bool {
	return p != "" && filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsRune(p, 0)
}

// under reports whether p is strictly inside dir.
func under(p, dir string) bool {
	return strings.HasPrefix(p, dir+"/") && len(p) > len(dir)+1
}

// opKind is one step of building the sandbox root.
type opKind int

const (
	opMkdir   opKind = iota // directory at dst
	opTouch                 // empty file at dst (a bind target)
	opSymlink               // symlink dst -> src
	opBind                  // bind src onto dst, then remount with flags
	opMount                 // mount a fresh fstype at dst with flags and data
)

type op struct {
	kind   opKind
	src    string // host path (bind) or link target (symlink)
	dst    string // path inside the sandbox root
	fstype string
	data   string
	ro     bool
	noexec bool
	nodev  bool
}

// hostInfo is what plan needs to know about the host, so tests can fake it.
type hostInfo interface {
	// kind returns "dir", "file", "dev", "link" (with its target) or "" if
	// the path does not exist.
	kind(path string) (k, target string)
}

// plan lists the steps that build the sandbox root, in order. Directory
// creation always comes before anything placed inside it.
func plan(s *Spec, h hostInfo) ([]op, error) {
	var ops []op
	dirs := map[string]bool{"/": true}
	mkdirs := func(p string) {
		var chain []string
		for d := p; !dirs[d]; d = filepath.Dir(d) {
			chain = append(chain, d)
		}
		for i := len(chain) - 1; i >= 0; i-- {
			dirs[chain[i]] = true
			ops = append(ops, op{kind: opMkdir, dst: chain[i]})
		}
	}

	// /usr: QEMU, its libraries, modules and firmware. Read-only, but
	// executable: QEMU and the dynamic loader live here.
	mkdirs("/usr")
	ops = append(ops, op{kind: opBind, src: "/usr", dst: "/usr", ro: true, nodev: true})
	for _, d := range libDirs {
		switch k, target := h.kind(d); k {
		case "link":
			ops = append(ops, op{kind: opSymlink, src: target, dst: d})
		case "dir":
			mkdirs(d)
			ops = append(ops, op{kind: opBind, src: d, dst: d, ro: true, nodev: true})
		}
	}
	if k, _ := h.kind("/etc/ld.so.cache"); k == "file" {
		mkdirs("/etc")
		ops = append(ops, op{kind: opTouch, dst: "/etc/ld.so.cache"},
			op{kind: opBind, src: "/etc/ld.so.cache", dst: "/etc/ld.so.cache", ro: true, nodev: true, noexec: true})
	}

	// Device nodes. A bind of a device node keeps working for writes on a
	// read-only tmpfs, so only exec and suid are taken away.
	mkdirs("/dev")
	devs := append([]string(nil), baseDevices...)
	for _, d := range s.Devices {
		if !contains(devs, d) {
			devs = append(devs, d)
		}
	}
	for _, d := range devs {
		k, _ := h.kind(d)
		if k == "" && contains(baseDevices, d) {
			continue // optional
		}
		if k != "dev" {
			return nil, fmt.Errorf("sandbox: %s is not a device node", d)
		}
		mkdirs(filepath.Dir(d))
		ops = append(ops, op{kind: opTouch, dst: d}, op{kind: opBind, src: d, dst: d, noexec: true})
	}

	// /proc for the new PID namespace: only process entries (subset=pid),
	// no /proc/sys, /proc/kcore and the like.
	mkdirs("/proc")
	ops = append(ops, op{kind: opMount, fstype: "proc", dst: "/proc", data: "subset=pid", nodev: true, noexec: true})
	if s.Sysfs {
		mkdirs("/sys")
		ops = append(ops, op{kind: opMount, fstype: "sysfs", dst: "/sys", ro: true, nodev: true, noexec: true})
	}

	for _, b := range s.Binds {
		k, _ := h.kind(b.Src)
		want := "file"
		if b.Dir {
			want = "dir"
		}
		if k != want {
			return nil, fmt.Errorf("sandbox: %s is not a %s", b.Src, want)
		}
		if b.Dir {
			mkdirs(b.Dst)
		} else {
			mkdirs(filepath.Dir(b.Dst))
			ops = append(ops, op{kind: opTouch, dst: b.Dst})
		}
		ops = append(ops, op{kind: opBind, src: b.Src, dst: b.Dst, ro: !b.Writable, nodev: true, noexec: true})
	}
	return ops, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
