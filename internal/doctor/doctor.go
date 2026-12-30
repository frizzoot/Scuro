// Package doctor checks whether a host can run Scuro, by capability and not by
// distribution name. It mirrors the checks in packaging/install.sh, so a host can be
// checked with just the scuro binary, and it only reads: it changes nothing and needs
// no root. The root-owned tool paths it reports are the same ones install.sh puts in
// the service units.
package doctor

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"scuro/internal/gpu"
	"scuro/internal/helperipc"
	"scuro/internal/ovmf"
	"scuro/internal/trust"
	"scuro/internal/vm"
)

// Level is how serious a result is.
type Level int

const (
	OK   Level = iota
	Warn       // works, but something is limited or optional is missing
	Bad        // Scuro cannot run here
)

// Group is what a check is for. scuro doctor prints the groups in the order
// of Groups, and a result without a group is Required.
type Group string

const (
	Required    Group = "Required"          // VMs cannot run without it
	ImageBuilds Group = "Image builds"      // only building images needs it
	Optional    Group = "Optional features" // only some VMs or features need it
)

// Groups is the order scuro doctor prints the groups in.
var Groups = []Group{Required, ImageBuilds, Optional}

// Result is one check's outcome.
type Result struct {
	Level Level
	Msg   string
	// Hint is what to do about it: an action, then a command or package when
	// there is one. Empty when the message needs none.
	Hint  string
	Group Group
}

// GroupOf is the result's group, Required when it names none.
func (r Result) GroupOf() Group {
	if r.Group == "" {
		return Required
	}
	return r.Group
}

// InGroup puts every result of rs in group g.
func InGroup(g Group, rs []Result) []Result {
	for i := range rs {
		rs[i].Group = g
	}
	return rs
}

// Env is everything the checks read, so tests can use a fake host.
type Env struct {
	CheckPeers   bool         // include peering diagnostics before any host is paired
	PeerIdentity func() error // check the helper's published identity, if available
	Root         string       // prefix for /dev, /sys, /proc, /etc and /lib; "" is the real host
	ToolDirs     []string     // where programs are looked for; the system directories, never $PATH
	Owner        uint32       // uid that must own programs run as root; 0 on a real host
	Run          func(name string, args ...string) string
	Trusted      func(path string) error // decides whether doctor may run a program; nil: trust.CheckProgram
	Kernel       string                  // running kernel release, e.g. 7.2.11-arch1-1
	Arch         string                  // architecture of the host as Go names it, e.g. arm64
	PageSize     int                     // size of a memory page in bytes
	// PackageManager is "apt", "dnf", "pacman" or "": it only chooses which package
	// names are printed. Nothing is installed.
	PackageManager string
}

// SystemDirs is where programs are looked for on a real host.
var SystemDirs = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// packages maps a tool to its package name per package manager.
var packages = map[string]map[string]string{
	"qemu-system-x86_64":  {"apt": "qemu-system-x86", "dnf": "qemu-system-x86-core", "pacman": "qemu-system-x86"},
	"qemu-system-aarch64": {"apt": "qemu-system-arm", "dnf": "qemu-system-aarch64-core", "pacman": "qemu-system-aarch64"},
	"nft":                 {"apt": "nftables", "dnf": "nftables", "pacman": "nftables"},
	"setpriv":             {"apt": "util-linux", "dnf": "util-linux", "pacman": "util-linux"},
	"mkfs.ext4":           {"apt": "e2fsprogs", "dnf": "e2fsprogs", "pacman": "e2fsprogs"},
	"systemctl":           {"apt": "systemd", "dnf": "systemd", "pacman": "systemd"},
	"mkosi":               {"apt": "mkosi", "dnf": "mkosi", "pacman": "mkosi"},
	"debootstrap":         {"apt": "debootstrap", "dnf": "debootstrap", "pacman": "debootstrap"},
	"mkfs.erofs":          {"apt": "erofs-utils", "dnf": "erofs-utils", "pacman": "erofs-utils"},
	"veritysetup":         {"apt": "cryptsetup-bin", "dnf": "veritysetup", "pacman": "cryptsetup"},
	"ssh":                 {"apt": "openssh-client", "dnf": "openssh-clients", "pacman": "openssh"},
	"swtpm":               {"apt": "swtpm", "dnf": "swtpm", "pacman": "swtpm"},
	"qemu-img":            {"apt": "qemu-utils", "dnf": "qemu-img", "pacman": "qemu-img"},
}

func (e *Env) path(p string) string { return filepath.Join(e.Root, p) }

func (e *Env) exists(p string) bool { _, err := os.Stat(e.path(p)); return err == nil }

func (e *Env) find(name string) string {
	for _, d := range e.ToolDirs {
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
			return p
		}
	}
	return ""
}

func (e *Env) trusted(p string) error {
	if e.Trusted != nil {
		return e.Trusted(p)
	}
	return trust.CheckProgram(p, e.Owner)
}

// run runs one of the host's programs. Doctor can run as root, so the program
// comes from the system directories and only root can change it. "" when there
// is none.
func (e *Env) run(tool string, args ...string) string {
	p := e.find(tool)
	if e.Run == nil || p == "" || e.trusted(p) != nil {
		return ""
	}
	return e.Run(p, args...)
}

// missingTools returns the tools not found, and the package names that
// provide them on this host's package manager.
func (e *Env) missingTools(tools ...string) (missing, hints []string) {
	for _, t := range tools {
		if e.find(t) == "" {
			missing = append(missing, t)
			if n := packages[t][e.PackageManager]; n != "" {
				hints = append(hints, n)
			}
		}
	}
	return missing, hints
}

func (e *Env) hint(tool string) string {
	if n := packages[tool][e.PackageManager]; n != "" {
		return "Install the package: " + n
	}
	return ""
}

// wslUpdate is the remedy for a WSL2 kernel that is too old: Microsoft's newer
// kernels ship vhost_vsock as a module and mount cgroup v2 only.
const wslUpdate = "Update WSL from Windows: wsl --update, then wsl --shutdown"

// wslNested and wslSystemd are the WSL settings Scuro needs: KVM inside the
// WSL2 VM, and systemd as its init so the services run.
const (
	wslNested  = `Nested virtualization needs Windows 11 and VT-x or AMD-V on; check that %UserProfile%\.wslconfig has nestedVirtualization=true (or nothing) under [wsl2], then run wsl --shutdown`
	wslSystemd = "Turn on systemd: add systemd=true under [boot] in /etc/wsl.conf, then run wsl --shutdown from Windows"
)

// IsWSL reports whether a kernel release is a Microsoft WSL2 kernel.
func IsWSL(kernel string) bool { return strings.Contains(strings.ToLower(kernel), "microsoft") }

var versionRE = regexp.MustCompile(`version (\d+)\.(\d+)`)

// Run does every check, in a fixed order: the Required group, then Image
// builds, then Optional features.
func Run(e Env) []Result {
	var out []Result
	group := Required
	add := func(l Level, f string, a ...any) {
		out = append(out, Result{Level: l, Msg: fmt.Sprintf(f, a...), Group: group})
	}
	addH := func(l Level, hint, f string, a ...any) {
		out = append(out, Result{Level: l, Msg: fmt.Sprintf(f, a...), Hint: hint, Group: group})
	}

	wsl := IsWSL(e.Kernel)
	arm := e.Arch == "arm64"
	qemu, oldest, known := vm.QEMU(e.Arch)
	if !known {
		add(Bad, "Scuro cannot run VMs on this computer. Its architecture is %s, and Scuro needs amd64 or arm64", e.Arch)
	}

	// An installer that was cut off blocks every VM start until it runs again.
	switch {
	case e.exists(helperipc.PackageMarker):
		addH(Bad, "Wait for it, or run the same install again. See scuro help guide getting-started",
			"A Scuro package install is not finished. VMs cannot start")
	case e.exists(helperipc.SourceMarker):
		addH(Bad, "Wait for it, or run the installer again", "The Scuro installer is not finished. VMs cannot start")
	case e.exists(helperipc.UnfinishedMarker):
		addH(Bad, "Run the same install again. See scuro help guide getting-started",
			"The last Scuro install did not finish. VMs cannot start")
	}

	// Kernel facilities.
	switch {
	case e.exists("/dev/kvm"):
		add(OK, "/dev/kvm")
	case wsl:
		addH(Bad, wslNested, "/dev/kvm is missing. WSL2 runs VMs only with nested virtualization")
	case arm:
		addH(Bad, "Use a 64-bit kernel with KVM. On a VM, turn on nested virtualization", "/dev/kvm is missing")
	default:
		addH(Bad, "Enable virtualization (VT-x/AMD-V) in the firmware and load the kvm module", "/dev/kvm is missing")
	}
	if arm {
		add(OK, "ARM computer with memory pages of %d KiB", e.PageSize/1024)
	}
	switch {
	case e.exists("/run/systemd/system"):
		add(OK, "systemd")
	case wsl:
		addH(Bad, wslSystemd, "systemd is not running. Scuro's services need systemd")
	default:
		add(Bad, "systemd is not running. Scuro's services need systemd")
	}
	switch controllers, err := os.ReadFile(e.path("/sys/fs/cgroup/cgroup.controllers")); {
	case err != nil && wsl:
		addH(Bad, wslUpdate, "cgroup v2 is not mounted alone at /sys/fs/cgroup. This WSL kernel uses the mixed v1/v2 layout")
	case err != nil:
		add(Bad, "cgroup v2 is not mounted at /sys/fs/cgroup")
	default:
		if missing := helperipc.MissingControllers(string(controllers)); len(missing) > 0 {
			hint := "Use a kernel that has them"
			if slices.Contains(missing, "memory") {
				hint = "Add cgroup_enable=memory to the kernel command line and restart the host. On a Raspberry Pi, it goes at the end of the only line of /boot/firmware/cmdline.txt"
			}
			addH(Bad, hint, "The kernel does not offer these cgroup controllers, which limit each VM: %s", strings.Join(missing, " "))
			break
		}
		add(OK, "cgroup v2")
		// Another program can keep a controller from the services, for
		// example cpu, if it runs with real-time priority.
		own, err := os.ReadFile(e.path("/sys/fs/cgroup/system.slice/scuro-helper.service/cgroup.controllers"))
		if missing := helperipc.MissingControllers(string(own)); err == nil && len(missing) > 0 {
			addH(Bad, "See: systemctl status scuro-helper", "systemd does not give the scuro-helper service these cgroup controllers, which limit each VM: %s", strings.Join(missing, " "))
		}
	}
	vsock := e.exists("/dev/vhost-vsock") || e.exists("/sys/module/vhost_vsock")
	noModules := e.Kernel != "" && !e.exists("/lib/modules/"+e.Kernel) && !e.exists("/usr/lib/modules/"+e.Kernel)
	if noModules && !wsl {
		addH(Bad, "Restart the host, then run scuro doctor again", "The modules of the running kernel %s are missing. This usually occurs after a kernel update", e.Kernel)
	}
	switch {
	case vsock:
		add(OK, "vhost_vsock")
	case wsl && noModules:
		// Older WSL2 kernels are built without modules and without vhost_vsock.
		addH(Bad, wslUpdate, "The WSL kernel %s has no vhost_vsock. Scuro reaches guests only through vhost_vsock", e.Kernel)
	default:
		addH(Warn, "Load the module: sudo modprobe vhost_vsock", "vhost_vsock is not loaded")
	}

	// Programs the root services run: only from root-owned system directories.
	for _, t := range []string{qemu, "nft"} {
		if t == "" {
			continue
		}
		p := e.find(t)
		if p == "" {
			addH(Bad, e.hint(t), "%s is not installed", t)
			continue
		}
		if err := e.trusted(p); err != nil {
			add(Bad, "%s at %s is not safe for a root service: %v", t, p, err)
		} else {
			add(OK, "%s: %s", t, p)
		}
		if m := versionRE.FindStringSubmatch(e.run(t, "--version")); t == qemu && m != nil {
			var v [2]int
			v[0], _ = strconv.Atoi(m[1])
			v[1], _ = strconv.Atoi(m[2])
			if slices.Compare(v[:], oldest[:]) < 0 {
				level := Warn
				if arm {
					level = Bad // no VM starts, because QEMU stops at an unknown option
				}
				addH(level, fmt.Sprintf("Install QEMU %d.%d or newer", oldest[0], oldest[1]), "QEMU %d.%d is too old for the options that Scuro uses", v[0], v[1])
			}
		}
	}
	missing, hints := e.missingTools("systemctl", "setpriv", "mkfs.ext4")
	if len(missing) == 0 {
		add(OK, "tools: systemctl setpriv mkfs.ext4")
	} else {
		addH(Bad, pkgList(hints), "Missing tools: %s", strings.Join(missing, " "))
	}

	if p := e.find("swtpm"); p == "" {
		// The installer refuses to go on without swtpm, so doctor does too.
		addH(Bad, e.hint("swtpm"), "swtpm is not installed. The default Debian VM and other VMs that require a virtual TPM cannot start")
	} else if err := e.trusted(p); err != nil {
		add(Bad, "The root helper cannot use swtpm at %s: %v. VMs that require a virtual TPM cannot start", p, err)
	} else {
		add(OK, "swtpm: %s", p)
	}
	// The router needs a resolver.
	if b, err := os.ReadFile(e.path("/etc/resolv.conf")); err == nil && hasNameserver(string(b)) {
		add(OK, "DNS resolver configured")
	} else {
		add(Bad, "No nameserver in /etc/resolv.conf. The router needs DNS")
	}

	// Only building or importing images needs these.
	group = ImageBuilds
	// Portable builds (scuro build -backend builder) and scuro import-oci need
	// mkfs.erofs with --tar support and veritysetup on the host.
	missing, hints = e.missingTools("mkfs.erofs", "veritysetup")
	if len(missing) > 0 {
		addH(Warn, pkgList(hints), "Missing portable image build tools: %s (needed by scuro build and scuro import-oci)", strings.Join(missing, " "))
	} else if erofsPath := e.find("mkfs.erofs"); e.trusted(erofsPath) != nil {
		add(Warn, "mkfs.erofs at %s is not trusted: %v", erofsPath, e.trusted(erofsPath))
	} else if e.Run != nil && !strings.Contains(e.Run(erofsPath, "--help"), "--tar") {
		addH(Warn, "Upgrade erofs-utils to version 1.7 or newer with --tar support.", "mkfs.erofs does not support --tar (needed by portable scuro build and scuro import-oci)")
	} else {
		add(OK, "image build tools: mkfs.erofs (--tar) veritysetup")
	}
	// Source Debian builds need debootstrap; mkosi is only for optional source builds.
	if e.find("debootstrap") != "" {
		found := "debootstrap"
		if e.find("mkosi") != "" {
			found += " mkosi"
		}
		add(OK, "source image tools: %s", found)
	} else {
		addH(OK, e.hint("debootstrap"), "debootstrap is not installed (only needed for source Debian builds; portable scuro build uses the builder VM)")
	}

	// Only some VMs and features need these.
	group = Optional
	if f := cpuFeatures(e.path("/proc/cpuinfo")); f != nil && !slices.Contains(f, "aes") {
		add(Warn, "The CPU has no AES instructions. Encrypted disks are slow")
	}
	if e.find("ssh") == "" {
		addH(Warn, e.hint("ssh"), "ssh is not installed. Only scuro ssh needs it")
	}
	if arm {
		add(OK, "On an ARM computer, VMs cannot have a GPU or start from an imported disk")
	} else {
		e.x86Checks(add, addH)
	}
	out = append(out, InGroup(Optional, e.peerChecks())...)
	return out
}

// x86Checks are the optional checks for GPU VMs and imported disks.
func (e *Env) x86Checks(add func(l Level, f string, a ...any), addH func(l Level, hint, f string, a ...any)) {
	wsl := IsWSL(e.Kernel)
	iommu, _ := os.ReadDir(e.path("/sys/kernel/iommu_groups"))
	cards, _ := gpu.Sysfs(e.path("/sys")).Display()
	switch usable := slices.ContainsFunc(cards, gpu.Device.Supported); {
	case len(iommu) == 0 && wsl:
		add(Warn, "This WSL2 host has no IOMMU. Only CPU VMs can run")
	case !usable:
		// The IOMMU matters only for GPU VMs.
		add(OK, "No supported GPU, so only CPU VMs can run. "+gpu.Needs)
	case len(iommu) == 0:
		add(Warn, "No IOMMU groups. GPU passthrough is not available")
	default:
		add(OK, "IOMMU active, and a supported GPU")
	}
	// Importing existing VMs: raw disks need nothing; other formats need
	// qemu-img, and guests that boot with UEFI need the OVMF firmware.
	if e.find("qemu-img") == "" {
		addH(Warn, e.hint("qemu-img"), "qemu-img is not installed. scuro import reads only raw disks, not qcow2, vmdk, vhdx or vdi")
	}
	if code, _ := ovmf.Find(e.Root); code == "" {
		addH(Warn, e.ovmfHint(), "No OVMF firmware found. Imported VMs that use UEFI cannot start")
	}
}

// cpuFeatures returns the features of the first processor in a cpuinfo file,
// or nil if it names none.
func cpuFeatures(path string) []string {
	b, _ := os.ReadFile(path)
	for l := range strings.Lines(string(b)) {
		if k, v, ok := strings.Cut(l, ":"); ok && slices.Contains([]string{"flags", "Features"}, strings.TrimSpace(k)) {
			return strings.Fields(v)
		}
	}
	return nil
}

func (e *Env) ovmfHint() string {
	switch e.PackageManager {
	case "apt":
		return "Install the package: ovmf"
	case "dnf", "pacman":
		return "Install the package: edk2-ovmf"
	}
	return ""
}

func pkgList(p []string) string {
	if len(p) == 0 {
		return ""
	}
	return "Install the packages: " + strings.Join(p, " ")
}

// Worst returns the most serious level in rs.
func Worst(rs []Result) Level {
	w := OK
	for _, r := range rs {
		if r.Level > w {
			w = r.Level
		}
	}
	return w
}

// hasNameserver reports whether a resolv.conf names a server. The fields of a
// line may be indented and separated by tabs.
func hasNameserver(conf string) bool {
	for line := range strings.Lines(conf) {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "nameserver" {
			return true
		}
	}
	return false
}
