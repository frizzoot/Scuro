package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"scuro/internal/chansec"
	"scuro/internal/proto"
	"scuro/internal/systemlist"
	"scuro/internal/workload"
)

// VaultMount is where the vault is mounted, and so where a machine whose
// root is its vault has that root until SwitchRoot.
const VaultMount = "/vault"

// VaultAttached reports whether the host gave this VM a vault disk.
func VaultAttached() bool {
	_, err := FindBySerial(vaultSerial)
	return err == nil
}

// InstallSystem installs the system the image lists into root, the mounted
// vault, on the machine's first start, and does nothing once it is there. An
// install cut short (power lost, a download failed) is started again from
// nothing on the next start; a vault that holds files but no system, and no
// sign of an install in progress, is never touched.
func InstallSystem(root string, up Upstream) error {
	if _, err := os.Stat(filepath.Join(root, systemInstalledMark)); err == nil {
		Logf("system: installed; starting it")
		return nil
	}
	cfgData, err := readLimited(filepath.Join(systemDir, systemlist.ConfigFile), 64<<10)
	if err != nil {
		return fmt.Errorf("system: %w", err)
	}
	cfg, err := systemlist.ParseConfig(cfgData)
	if err != nil {
		return err
	}
	indexData, err := readLimited(filepath.Join(systemDir, systemlist.PackagesFile), systemlist.MaxFile)
	if err != nil {
		return fmt.Errorf("system: %w", err)
	}
	index, err := systemlist.ParsePackages(bytes.NewReader(indexData))
	if err != nil {
		return fmt.Errorf("system: %w", err)
	}
	seed := filepath.Join(systemDir, systemlist.SeedFile)
	sf, err := os.Open(seed)
	if err != nil {
		return fmt.Errorf("system: %w", err)
	}
	paths, err := systemlist.SeedPaths(io.LimitReader(sf, systemlist.MaxSeed))
	sf.Close()
	if err != nil {
		return err
	}
	plan, err := systemlist.Plan(paths, index)
	if err != nil {
		return err
	}
	if err := startInstall(root); err != nil {
		return err
	}
	if err := allowDevices(root); err != nil {
		return err
	}
	// Open before the first write, so that syncDisk sees each failed one.
	disk, err := os.Open(root)
	if err != nil {
		return err
	}
	defer disk.Close()

	for _, d := range []string{debCacheDir, "/var/lib/apt/lists"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			return err
		}
	}
	lists := filepath.Join(root, "var/lib/apt/lists", cfg.Lists)
	if err := os.WriteFile(lists, indexData, 0o644); err != nil {
		return err
	}
	bundle, err := installTrust()
	if err != nil {
		return err
	}
	client, err := systemClient(up, bundle)
	if err != nil {
		return err
	}
	var total int64
	for _, p := range plan {
		total += p.Size
	}
	var hosts []string
	for _, s := range cfg.Sources {
		hosts = append(hosts, systemlist.SourceHost(s))
	}
	Logf("system: first start; installing %s (%d packages, %s) from %s", cfg.Suite, len(plan), mib(total), strings.Join(hosts, ", then "))
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	err = fetchPackages(ctx, client, cfg.Sources, plan, root)
	cancel()
	if err != nil {
		return fmt.Errorf("system: download failed (the policy must allow the software sources): %w", err)
	}
	Logf("system: %d packages downloaded; each matches the image's list", len(plan))

	// debootstrap's first stage only unpacks, with the image's own small
	// tools; the second runs inside the new system, with its own dpkg.
	// The mirror names the package index the second stage looks for.
	mirror, err := cfg.Mirror()
	if err != nil {
		return err
	}
	first := exec.Command("/usr/sbin/debootstrap", "--foreign", "--arch="+cfg.Arch, "--variant="+cfg.Variant, "--unpack-tarball="+seed, cfg.Suite, root, mirror)
	first.Env = []string{systemPath, "HOME=/root", "LC_ALL=C"}
	first.Stdout, first.Stderr = os.Stderr, os.Stderr
	if err := runChild(first); err != nil {
		return fmt.Errorf("system: unpacking: %w", err)
	}
	// dpkg need not sync each file it unpacks: finishInstall syncs them all.
	dpkgFast := filepath.Join(root, dpkgInstallConfig)
	if err := replaceFile(dpkgFast, []byte("force-unsafe-io\n"), 0o644); err != nil {
		return fmt.Errorf("system: %w", err)
	}
	second := &exec.Cmd{
		Path: "/debootstrap/debootstrap", Args: []string{"debootstrap", "--second-stage"},
		Env: []string{systemPath, "HOME=/root", "LC_ALL=C"}, Dir: "/",
		Stdout: os.Stderr, Stderr: os.Stderr,
		SysProcAttr: &syscall.SysProcAttr{Chroot: root},
	}
	err = runChild(second)
	unmountUnder(root)
	if err != nil {
		logTail(filepath.Join(root, "debootstrap/debootstrap.log"), 40)
		return fmt.Errorf("system: setting up: %w", err)
	}
	// Later installs by the owner sync as usual.
	if err := os.Remove(dpkgFast); err != nil {
		return fmt.Errorf("system: %w", err)
	}

	if err := layTree(filepath.Join(systemDir, systemlist.TreeDir), root); err != nil {
		return fmt.Errorf("system: %w", err)
	}
	if err := makeAccount(root, HostLogin); err != nil {
		return fmt.Errorf("system: the owner's account: %w", err)
	}
	// The downloads and the image's copy of the index have done their job;
	// apt fetches its own, signed, index on the first apt update.
	for _, p := range plan {
		os.Remove(filepath.Join(root, p.Dest))
	}
	os.Remove(lists)
	return finishInstall(disk, root, cfg)
}

// dpkgInstallConfig is there only while the second stage runs.
const dpkgInstallConfig = "etc/dpkg/dpkg.cfg.d/00-scuro-install"

// syncDisk writes the file system of f to its disk. Unlike sync(2), it reports
// a write that failed since f was opened.
func syncDisk(f *os.File) error {
	_, _, errno := syscall.Syscall(sysSyncfs, f.Fd(), 0, 0)
	runtime.KeepAlive(f)
	if errno != 0 {
		return fmt.Errorf("system: writing the installed files to the disk: %w", errno)
	}
	return nil
}

// makeAccount gives a new machine its owner's account: the owner's host
// login name, their public keys for scuro ssh, sudo without a password, and
// the VM's name as host name. Without one (an owner the host cannot name)
// the machine has root only, reached with scuro exec.
func makeAccount(root string, l *proto.Login) error {
	if l == nil {
		Logf("system: the host gave no login account; enable network.host_exec in its policy to administer this machine with scuro exec, as root")
		return nil
	}
	if err := l.Validate(); err != nil {
		return err
	}
	hosts := "127.0.0.1\tlocalhost\n127.0.1.1\t" + l.Hostname + "\n::1\tlocalhost ip6-localhost ip6-loopback\n"
	for name, body := range map[string]string{"etc/hostname": l.Hostname + "\n", "etc/hosts": hosts} {
		if err := replaceFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			return err
		}
	}
	passwd, err := os.ReadFile(filepath.Join(root, "etc/passwd"))
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(passwd), "\n") {
		if strings.HasPrefix(line, l.Name+":") {
			Logf("system: %s is already an account of the system; not making a login account (enable network.host_exec in its policy to administer it with scuro exec)", l.Name)
			return nil
		}
	}
	add := &exec.Cmd{
		Path: "/usr/sbin/useradd", Args: []string{"useradd", "--create-home", "--user-group", "--shell", "/bin/bash", "--uid", strconv.Itoa(l.UID), "--groups", "sudo", l.Name},
		Env: []string{systemPath, "LC_ALL=C"}, Dir: "/", Stdout: os.Stderr, Stderr: os.Stderr,
		SysProcAttr: &syscall.SysProcAttr{Chroot: root},
	}
	if err := runChild(add); err != nil {
		return fmt.Errorf("useradd: %w", err)
	}
	home := filepath.Join(root, "home", l.Name)
	st, err := os.Lstat(home)
	if err != nil {
		return err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.IsDir() {
		return errors.New("the new home directory is not a directory")
	}
	uid, gid := int(sys.Uid), int(sys.Gid)
	sudoers := l.Name + " ALL=(ALL:ALL) NOPASSWD: ALL\n"
	if err := replaceFile(filepath.Join(root, "etc/sudoers.d/scuro-login"), []byte("# Scuro: the machine's owner, from the host.\n"+sudoers), 0o440); err != nil {
		return err
	}
	ssh := filepath.Join(home, ".ssh")
	if err := os.Mkdir(ssh, 0o700); err != nil && !os.IsExist(err) {
		return err
	}
	var keys strings.Builder
	for _, k := range l.Keys {
		line, err := proto.CheckLoginKey(k)
		if err != nil {
			return err
		}
		keys.WriteString(line + " scuro-host\n")
	}
	ak := filepath.Join(ssh, "authorized_keys")
	if err := replaceFile(ak, []byte(keys.String()), 0o600); err != nil {
		return err
	}
	for _, p := range []string{ssh, ak} {
		if err := os.Lchown(p, uid, gid); err != nil {
			return err
		}
	}
	keyWord := "keys"
	if len(l.Keys) == 1 {
		keyWord = "key"
	}
	Logf("system: made the account %s (uid %d, sudo without a password, %d ssh %s from the host)", l.Name, uid, len(l.Keys), keyWord)
	if len(l.Keys) == 0 {
		Logf("system: no ssh keys came from the host (none in ~/.ssh); enable network.host_exec in its policy, then add a public key with scuro exec before scuro ssh")
	}
	return nil
}

// replaceFile writes a fresh file at p, never through a link left there.
func replaceFile(p string, b []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.WriteFile(p, b, mode); err != nil {
		return err
	}
	return os.Chmod(p, mode)
}

// startInstall checks that root may be installed into and marks it as being
// installed, clearing what an earlier, unfinished install left.
func startInstall(root string) error {
	mark := filepath.Join(root, systemInstallingMark)
	ents, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	_, statErr := os.Stat(mark)
	resuming := statErr == nil
	for _, e := range ents {
		if e.Name() == "lost+found" || e.Name() == systemInstallingMark {
			continue
		}
		if !resuming {
			return errors.New("system: the vault holds files but no installed system. It was not changed. Restore it from a backup, or remove the vault of the machine to install the system again")
		}
	}
	if resuming {
		Logf("system: an earlier install did not finish; starting it again")
		unmountUnder(root)
		for _, e := range ents {
			if e.Name() == "lost+found" || e.Name() == systemInstallingMark {
				continue
			}
			if err := os.RemoveAll(filepath.Join(root, e.Name())); err != nil {
				return err
			}
		}
	}
	if err := writeSynced(mark, nil, 0o600); err != nil {
		return err
	}
	return syncDir(root)
}

// finishInstall records the system as installed. The record goes in last, so
// a vault that has it holds a whole system. disk is root, opened before the
// install wrote to it.
func finishInstall(disk *os.File, root string, cfg *systemlist.Config) error {
	if err := syncDisk(disk); err != nil {
		return err
	}
	rec := fmt.Sprintf("suite=%s\ninstalled=%s\n", cfg.Suite, time.Now().UTC().Format(time.RFC3339))
	p := filepath.Join(root, systemInstalledMark)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	if err := writeSynced(p, []byte(rec), 0o644); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(p)); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(root, systemInstallingMark)); err != nil {
		return err
	}
	if err := syncDir(root); err != nil {
		return err
	}
	Logf("system: installed %s into the vault", cfg.Suite)
	return nil
}

// installTrust is the CA bundle the downloads are checked with: the trust
// bundle with the router's inspection CA when there is one, else the image's.
func installTrust() ([]byte, error) {
	if b, err := os.ReadFile(filepath.Join(TrustDir, trustBundleName)); err == nil {
		return b, nil
	}
	b, err := os.ReadFile(SystemBundle)
	if err != nil {
		return nil, fmt.Errorf("system: no CA bundle in the image (%s): %w", SystemBundle, err)
	}
	return b, nil
}

// unmountUnder takes away whatever is mounted below root (debootstrap mounts
// /proc and /sys in the new system and may leave them), deepest first.
func unmountUnder(root string) {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return
	}
	var under []string
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		mp := unescapeMount(f[4])
		if strings.HasPrefix(mp, root+"/") {
			under = append(under, mp)
		}
	}
	sort.Slice(under, func(i, j int) bool { return len(under[i]) > len(under[j]) })
	for _, mp := range under {
		syscall.Unmount(mp, syscall.MNT_DETACH)
	}
}

// unescapeMount undoes the octal escapes mountinfo uses for spaces and such.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			var n byte
			ok := true
			for _, c := range s[i+1 : i+4] {
				if c < '0' || c > '7' {
					ok = false
					break
				}
				n = n*8 + byte(c-'0')
			}
			if ok {
				out = append(out, n)
				i += 3
				continue
			}
		}
		out = append(out, s[i])
	}
	return string(out)
}

// layTree copies the image's files for the new system over it, once, at
// install. They are the machine's own files from then on: the user may change
// them like any other.
func layTree(src, root string) error {
	if _, err := os.Stat(src); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil || rel == "." {
			return err
		}
		dst := filepath.Join(root, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			return os.MkdirAll(dst, info.Mode().Perm())
		case d.Type()&fs.ModeSymlink != 0:
			t, err := os.Readlink(p)
			if err != nil {
				return err
			}
			os.Remove(dst)
			return os.Symlink(t, dst)
		case d.Type().IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			os.Remove(dst) // never write through a link the system left there
			return os.WriteFile(dst, b, info.Mode().Perm())
		}
		return fmt.Errorf("tree: %s is not a file, directory or link", rel)
	})
}

// logTail prints the last n lines of a file to the console, for a failure
// whose reason debootstrap wrote only to its own log.
func logTail(file string, n int) {
	b, err := readLimited(file, 4<<20)
	if err != nil {
		Logf("system: no log to show: %v", err)
		return
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	Logf("system: the end of debootstrap's log:")
	for _, l := range lines {
		Logf("    %s", l)
	}
}

// allowDevices lets the vault hold working device nodes and setuid programs.
// The agent mounts it nosuid,nodev; debootstrap refuses such a target, and
// the new system's /dev/null would not open. Only the agent runs until the
// workload starts, so nothing untrusted can use them here. A root that is not
// a mount point of its own (a directory in a test) is left as it is.
func allowDevices(root string) error {
	err := syscall.Mount("", root, "", syscall.MS_REMOUNT|syscall.MS_BIND, "")
	if err != nil && err != syscall.EINVAL {
		return fmt.Errorf("system: remount %s for the install: %w", root, err)
	}
	return nil
}

// SetHostName gives the kernel the name of this VM. Until something sets it, a
// shell shows "(none)". SwitchRoot sets it again to what the system of a machine
// says. peer is nil without end-to-end encryption.
func SetHostName(peer *chansec.Peer) {
	if err := syscall.Sethostname([]byte(hostName(peer, HostLogin))); err != nil {
		Logf("WARNING: could not set the host name: %v", err)
	}
}

// hostName returns the name that the host gave this VM, or a common one.
func hostName(peer *chansec.Peer, login *proto.Login) string {
	switch {
	case login != nil:
		return login.Hostname
	case peer != nil:
		return peer.Name
	}
	return "localhost"
}

// SwitchRoot makes the vault the root of the machine. The pseudo-filesystems
// move along; the image's root is let go (the agent is already in memory).
// The vault is mounted like a normal root from here on, so setuid programs
// such as sudo work, and /tmp and /dev/shm lose noexec as on a normal Debian
// machine.
func SwitchRoot(root string) error {
	mountinfo, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return fmt.Errorf("switch root: read mounts: %w", err)
	}
	if err := syscall.Mount("", root, "", syscall.MS_REMOUNT|syscall.MS_BIND, ""); err != nil {
		return fmt.Errorf("switch root: remount %s: %w", root, err)
	}
	for _, dir := range machineRootMounts(mountinfo) {
		dst, err := machineMountpoint(root, dir)
		if err != nil {
			return err
		}
		if err := syscall.Mount(dir, dst, "", syscall.MS_MOVE, ""); err != nil {
			return fmt.Errorf("switch root: move %s: %w", dir, err)
		}
	}
	if err := os.Chdir(root); err != nil {
		return fmt.Errorf("switch root: %w", err)
	}
	// pivot_root(".", ".") stacks the old root on top of the new one;
	// detaching it leaves the new one alone.
	if err := syscall.PivotRoot(".", "."); err != nil {
		return fmt.Errorf("switch root: pivot_root: %w", err)
	}
	if err := syscall.Unmount(".", syscall.MNT_DETACH); err != nil {
		return fmt.Errorf("switch root: letting go of the image root: %w", err)
	}
	if err := os.Chdir("/"); err != nil {
		return err
	}
	for _, d := range []string{"/tmp", "/dev/shm"} {
		if err := syscall.Mount("", d, "", syscall.MS_REMOUNT|syscall.MS_BIND|syscall.MS_NOSUID|syscall.MS_NODEV, ""); err != nil {
			return fmt.Errorf("switch root: remount %s: %w", d, err)
		}
	}
	// The kernel's host name is "(none)" until something sets it, and sudo
	// complains about a name it cannot resolve.
	if b, err := readLimited("/etc/hostname", 4<<10); err == nil {
		if h := strings.TrimSpace(string(b)); h != "" {
			if err := syscall.Sethostname([]byte(h)); err != nil {
				Logf("WARNING: could not set the host name: %v", err)
			}
		}
	}
	Logf("system: the vault is now the root")
	return nil
}

// Carry attached data and scratch along with the pseudo-filesystems. These
// are the agent's fixed mountpoints, not arbitrary paths from the writable OS.
func machineRootMounts(mountinfo []byte) []string {
	paths := []string{"/dev", "/proc", "/sys", "/run", "/tmp"}
	mounted := map[string]bool{}
	for _, line := range strings.Split(string(mountinfo), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 6 {
			mounted[unescapeMount(fields[4])] = true
		}
	}
	for _, dir := range []string{"/scratch", "/models", "/data", DriverMount} {
		if mounted[dir] {
			paths = append(paths, dir)
		}
	}
	return paths
}

func machineMountpoint(root, dir string) (string, error) {
	dst := filepath.Join(root, dir)
	mode := os.FileMode(0o755)
	if dir == "/tmp" {
		mode = 0o777 | os.ModeSticky
	}
	if err := os.Mkdir(dst, mode); err != nil && !errors.Is(err, os.ErrExist) {
		return "", fmt.Errorf("switch root: create %s: %w", dir, err)
	}
	// Never follow a symlink from a previous boot into another mountpoint.
	st, err := os.Lstat(dst)
	if err != nil || !st.IsDir() {
		return "", fmt.Errorf("switch root: %s must be a directory, not a symlink or file", dir)
	}
	return dst, nil
}

// MachineTrust writes the trust bundle the machine's programs use, from the
// machine's own CA certificates (which its user manages, with
// update-ca-certificates) plus the router's inspection CA when there is one.
// It is always there, at the same path, so the system's settings can name it.
func MachineTrust() error {
	sys, err := readLimited(SystemBundle, maxBundle)
	if err != nil {
		Logf("WARNING: the system has no usable CA bundle at %s; HTTPS downloads will fail (install ca-certificates): %v", SystemBundle, err)
	}
	ca, _ := os.ReadFile(filepath.Join(TrustDir, inspectCAName))
	if err := os.MkdirAll(TrustDir, 0o755); err != nil {
		return err
	}
	bundle := filepath.Join(TrustDir, trustBundleName)
	if err := os.WriteFile(bundle, joinPEM(sys, ca), 0o644); err != nil {
		return err
	}
	TrustEnv = []string{"SSL_CERT_FILE=" + bundle, "CURL_CA_BUNDLE=" + bundle, "REQUESTS_CA_BUNDLE=" + bundle, "GIT_SSL_CAINFO=" + bundle, "CARGO_HTTP_CAINFO=" + bundle}
	if len(ca) > 0 {
		TrustEnv = append(TrustEnv, "NODE_EXTRA_CA_CERTS="+filepath.Join(TrustDir, inspectCAName))
	}
	return writeSessionEnv(filepath.Join(TrustDir, sessionEnvFile), SessionEnv, TrustEnv)
}

// startMachine starts the first program of a machine whose root is its vault:
// as root, in a new session, without the agent's hardening.
func startMachine(w *workload.File) (<-chan syscall.WaitStatus, error) {
	dir := w.Dir
	if dir == "" {
		dir = "/"
	}
	env := append([]string{systemPath, "HOME=/root"}, ProxyEnv...)
	env = append(env, TrustEnv...)
	env = append(env, SecretEnv...)
	env = append(env, w.Env...)
	cmd := &exec.Cmd{
		Path: w.Argv[0], Args: w.Argv, Env: env, Dir: dir,
		Stdout: os.Stdout, Stderr: os.Stderr,
		SysProcAttr: &syscall.SysProcAttr{Setsid: true},
	}
	if shutdown.pending() {
		return nil, ErrShutdownRequested
	}
	ch, err := startChild(cmd, cmd.Start)
	if err != nil {
		return nil, err
	}
	pid := cmd.Process.Pid
	setExecContext(w, dir, w.Env)
	shutdown.started(pid)
	Logf("workload runs as root without the agent's hardening: the vault is this machine's root, and the VM and its policy are the boundary")
	return ch, nil
}

func writeSynced(p string, b []byte, mode os.FileMode) error {
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func syncDir(p string) error {
	d, err := os.Open(p)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func mib(n int64) string { return fmt.Sprintf("%d MiB", (n+(1<<20)-1)>>20) }

// RequestRestart asks the router to start this VM again once it has
// powered off.
func RequestRestart(dial func() (net.Conn, error)) error {
	c, err := dial()
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := proto.Write(c, proto.TypeConnectRequest, proto.ConnectRequest{Restart: true}); err != nil {
		return err
	}
	var rep proto.ConnectReply
	if err := proto.Read(c, proto.TypeConnectReply, &rep); err != nil {
		return err
	}
	if rep.Code != proto.CodeOK {
		return fmt.Errorf("router: %s", rep.Code)
	}
	return nil
}

// WatchMachinePower makes reboot and poweroff inside a machine whose root is
// its vault work as on a normal machine. Their commands (in the image's tree
// for the system) signal the agent, PID 1, as with busybox's init: SIGTERM
// to reboot, SIGUSR2 to power off; SIGINT is Ctrl-Alt-Del. A reboot asks
// the host to start the machine again, fresh (a new boot of the same image
// and vault); both then stop it the way the host's clean stop does.
func WatchMachinePower(askRestart func() error) {
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT, syscall.SIGUSR2)
	go func() {
		s := <-sig
		if s == syscall.SIGUSR2 {
			Logf("power off asked for inside the machine")
		} else if err := askRestart(); err != nil {
			Logf("reboot asked for inside the machine, but the host will not start it again (%v); powering off", err)
		} else {
			Logf("reboot asked for inside the machine; the host starts it again once it is off")
		}
		shutdown.request()
	}()
}
