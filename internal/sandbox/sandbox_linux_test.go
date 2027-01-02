package sandbox

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// The integration test runs this test binary as the launcher.
func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == Arg {
		Main(os.Args[2])
	}
	os.Exit(m.Run())
}

type fakeHost map[string]string // path -> kind, or "link:target"

func (f fakeHost) kind(p string) (string, string) {
	k := f[p]
	if t, ok := strings.CutPrefix(k, "link:"); ok {
		return "link", t
	}
	return k, ""
}

func goodSpec() *Spec {
	return &Spec{
		Root:    "/run/scuro-helper/sandbox-root",
		Devices: []string{"/dev/kvm"},
		UID:     64000, GID: 64000, Groups: []int{108},
		Argv: []string{"/usr/bin/qemu-system-x86_64", "-nodefaults"},
		Binds: []Bind{
			{Src: "/var/lib/scuro/images/base/kernel", Dst: "/vm/kernel"},
			{Src: "/var/lib/scuro/vms/a/scratch.raw", Dst: "/vm/scratch.raw", Writable: true},
			{Src: "/run/scuro-helper/vms/a", Dst: "/run/vm", Writable: true, Dir: true},
		},
	}
}

func TestValidate(t *testing.T) {
	if err := goodSpec().Validate(); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(*Spec){
		"root uid":         func(s *Spec) { s.UID = 0 },
		"root group":       func(s *Spec) { s.Groups = []int{0} },
		"qemu outside usr": func(s *Spec) { s.Argv[0] = "/opt/qemu" },
		"relative qemu":    func(s *Spec) { s.Argv[0] = "usr/bin/qemu" },
		"no argv":          func(s *Spec) { s.Argv = nil },
		"slash root":       func(s *Spec) { s.Root = "/" },
		"bind over usr":    func(s *Spec) { s.Binds[0].Dst = "/usr/bin/qemu-system-x86_64" },
		"bind over etc":    func(s *Spec) { s.Binds[0].Dst = "/etc/ld.so.cache" },
		"bind vm dir":      func(s *Spec) { s.Binds[0].Dst = "/vm" },
		"dotdot":           func(s *Spec) { s.Binds[0].Dst = "/vm/../usr" },
		"dup target":       func(s *Spec) { s.Binds[1].Dst = s.Binds[0].Dst },
		"device elsewhere": func(s *Spec) { s.Devices = append(s.Devices, "/etc/shadow") },
	}
	for name, f := range bad {
		s := goodSpec()
		f(s)
		if s.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDecodeRejectsUnknownFields(t *testing.T) {
	arg, err := goodSpec().Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(arg); err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(strings.Replace(arg, `"Sysfs"`, `"Extra":1,"Sysfs"`, 1)); err == nil {
		t.Fatal("unknown field accepted")
	}
}

func TestPlan(t *testing.T) {
	h := fakeHost{
		"/bin": "link:usr/bin", "/lib": "link:usr/lib", "/lib64": "link:usr/lib64", "/sbin": "dir",
		"/etc/ld.so.cache": "file",
		"/dev/null":        "dev", "/dev/urandom": "dev", "/dev/kvm": "dev",
		"/var/lib/scuro/images/base/kernel": "file",
		"/var/lib/scuro/vms/a/scratch.raw":  "file",
		"/run/scuro-helper/vms/a":           "dir",
	}
	ops, err := plan(goodSpec(), h)
	if err != nil {
		t.Fatal(err)
	}
	made := map[string]bool{"/": true}
	binds := map[string]op{}
	for _, o := range ops {
		if !made[filepath.Dir(o.dst)] {
			t.Errorf("%v placed before its parent directory exists", o)
		}
		switch o.kind {
		case opMkdir, opTouch, opSymlink:
			if made[o.dst] {
				t.Errorf("%s created twice", o.dst)
			}
			made[o.dst] = true
		case opBind:
			binds[o.dst] = o
		case opMount:
			if !made[o.dst] {
				t.Errorf("mount on missing %s", o.dst)
			}
		}
	}
	for dst, want := range map[string]op{
		"/usr":             {ro: true, nodev: true},
		"/sbin":            {ro: true, nodev: true},
		"/etc/ld.so.cache": {ro: true, nodev: true, noexec: true},
		"/dev/kvm":         {noexec: true},
		"/vm/kernel":       {ro: true, nodev: true, noexec: true},
		"/vm/scratch.raw":  {nodev: true, noexec: true},
		"/run/vm":          {nodev: true, noexec: true},
	} {
		got, ok := binds[dst]
		if !ok {
			t.Errorf("no bind for %s", dst)
			continue
		}
		if got.ro != want.ro || got.nodev != want.nodev || got.noexec != want.noexec {
			t.Errorf("%s: flags ro=%v nodev=%v noexec=%v", dst, got.ro, got.nodev, got.noexec)
		}
	}
	if _, ok := binds["/dev/zero"]; ok {
		t.Error("bound a base device the host does not have")
	}
	if !made["/bin"] || made["/sys"] {
		t.Error("expected /bin symlink and no /sys for a CPU VM")
	}

	gpu := goodSpec()
	gpu.Sysfs = true
	gpu.Devices = append(gpu.Devices, "/dev/vfio/vfio", "/dev/vfio/1")
	h["/dev/vfio/vfio"], h["/dev/vfio/1"] = "dev", "dev"
	ops, err = plan(gpu, h)
	if err != nil {
		t.Fatal(err)
	}
	var sys, vfio bool
	for _, o := range ops {
		sys = sys || (o.kind == opMount && o.fstype == "sysfs" && o.ro)
		vfio = vfio || (o.kind == opBind && o.dst == "/dev/vfio/1")
	}
	if !sys || !vfio {
		t.Errorf("GPU VM: read-only sysfs %v, vfio group %v", sys, vfio)
	}

	h["/var/lib/scuro/images/base/kernel"] = "link:/etc/shadow"
	if _, err := plan(goodSpec(), h); err == nil {
		t.Error("followed a symlinked VM file")
	}
	delete(h, "/dev/kvm")
	if _, err := plan(goodSpec(), h); err == nil {
		t.Error("missing /dev/kvm accepted")
	}
}

// TestLaunch runs a shell through the real launcher. It needs root and
// namespace support, so it is skipped elsewhere.
func TestLaunch(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := os.Stat("/usr/bin/sh"); err != nil {
		t.Skip("no /usr/bin/sh")
	}
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	root := filepath.Join(dir, "root")
	run := filepath.Join(dir, "run")
	os.Mkdir(root, 0o700)
	os.Mkdir(run, 0o700)
	os.Chown(run, 65534, 65534)
	ro := filepath.Join(dir, "ro")
	rw := filepath.Join(dir, "rw")
	os.WriteFile(ro, []byte("signed\n"), 0o644)
	os.WriteFile(rw, nil, 0o600)
	os.Chown(rw, 65534, 65534)

	script := `set -u
fail() { echo "FAIL: $*"; exit 1; }
[ "$$" = 1 ] || fail "pid $$"
[ "$(id -u)" = 65534 ] || fail "uid"
[ "$(cat /vm/ro)" = signed ] || fail "read ro"
echo x > /vm/ro 2>/dev/null && fail "wrote read-only file"
echo data > /vm/rw || fail "write rw"
echo x > /run/vm/sock || fail "write run dir"
touch /usr/x 2>/dev/null && fail "wrote /usr"
touch /newfile 2>/dev/null && fail "wrote root"
[ -e /etc/passwd ] && fail "host /etc visible"
[ -e /home ] && fail "host /home visible"
[ -e /proc/sys ] && fail "/proc/sys visible"
[ -e /sys/kernel ] && fail "/sys visible on a CPU VM"
[ "$(ls /proc | grep -c '^[0-9]')" -le 5 ] || fail "other processes visible"
[ -e /proc/HOSTPID ] && fail "test process visible"
[ "$(grep -c : /proc/self/net/dev)" = 1 ] || fail "host network interfaces visible"
grep -q '^ *lo:' /proc/self/net/dev || fail "only the empty namespace's loopback expected"
grep -q CapBnd:.0000000000000000 /proc/self/status || fail "bounding set"
grep -q 'NoNewPrivs:.1' /proc/self/status || fail "no_new_privs"
echo ok > /dev/null || fail "/dev/null"
echo ALLOK
`
	script = strings.Replace(script, "HOSTPID", strconv.Itoa(os.Getpid()), 1)
	s := &Spec{
		Root: root, UID: 65534, GID: 65534, Groups: []int{65534},
		Argv: []string{"/usr/bin/sh", "-c", script},
		Binds: []Bind{
			{Src: ro, Dst: "/vm/ro"},
			{Src: rw, Dst: "/vm/rw", Writable: true},
			{Src: run, Dst: RunDir, Writable: true, Dir: true},
		},
	}
	cmd, err := Command(s)
	if err != nil {
		t.Fatal(err)
	}
	cmd.SysProcAttr.Pdeathsig = syscall.SIGKILL
	out, err := cmd.CombinedOutput()
	if err != nil && strings.Contains(string(out), "operation not permitted") {
		t.Skipf("namespaces not allowed here: %s", out)
	}
	if err != nil || !strings.Contains(string(out), "ALLOK") {
		t.Fatalf("launch: %v\n%s", err, out)
	}
	if b, _ := os.ReadFile(rw); string(b) != "data\n" {
		t.Errorf("rw file on host = %q", b)
	}
	if _, err := os.Stat(filepath.Join(run, "sock")); err != nil {
		t.Errorf("run dir write not visible on host: %v", err)
	}
	// The sandbox's mounts must not leak into the host namespace.
	if ents, _ := os.ReadDir(root); len(ents) != 0 {
		t.Errorf("sandbox root visible on host: %v", ents)
	}
}

// QEMU and swtpm start in a network namespace of their own, which has no host
// interface to open a socket on.
func TestCommandUsesAnEmptyNetworkNamespace(t *testing.T) {
	cmd, err := Command(&Spec{Root: "/x", UID: 65534, GID: 65534, Argv: []string{"/usr/bin/true"}})
	if err != nil {
		t.Fatal(err)
	}
	flags := cmd.SysProcAttr.Cloneflags
	for name, f := range map[string]uintptr{"mount": syscall.CLONE_NEWNS, "pid": syscall.CLONE_NEWPID, "ipc": syscall.CLONE_NEWIPC, "network": syscall.CLONE_NEWNET} {
		if flags&f == 0 {
			t.Errorf("QEMU is not started in its own %s namespace", name)
		}
	}
}
