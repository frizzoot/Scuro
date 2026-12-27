package agent

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"scuro/internal/proto"
	"scuro/internal/systemlist"
)

// TestInstallSystemEndToEnd runs a real first-start install into a directory:
// downloads, checks, debootstrap's two stages and the tree. It needs root,
// debootstrap and network, so it runs only when SCURO_TEST_SYSTEM_DIR names a
// system directory (system.json, Packages, seed.tar, tree/). HTTPS_PROXY, if
// set, stands in for the router.
func TestInstallSystemEndToEnd(t *testing.T) {
	dir := os.Getenv("SCURO_TEST_SYSTEM_DIR")
	if dir == "" || os.Geteuid() != 0 {
		t.Skip("set SCURO_TEST_SYSTEM_DIR and run as root")
	}
	go Reap()
	systemDir = dir
	t.Cleanup(func() { systemDir = systemlist.Dir })
	root := t.TempDir()
	t.Cleanup(func() { unmountUnder(root) })
	// The agent mounts the vault nosuid,nodev; the install must cope with
	// that. Where the test may mount, use such a mount.
	if err := syscall.Mount("tmpfs", root, "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "size=2g"); err == nil {
		t.Cleanup(func() { syscall.Unmount(root, syscall.MNT_DETACH) })
	} else {
		t.Logf("running in a plain directory: %v", err)
	}
	HostLogin = &proto.Login{Name: "alex", UID: 1001, Hostname: "dev-box", Keys: []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"}}
	t.Cleanup(func() { HostLogin = nil })
	if err := InstallSystem(root, testUpstream(t)); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"usr/bin/apt", "usr/sbin/sshd", "usr/bin/sudo", systemInstalledMark} {
		if _, err := os.Stat(filepath.Join(root, p)); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	if _, err := os.Stat(filepath.Join(root, systemInstallingMark)); !os.IsNotExist(err) {
		t.Error("install mark left")
	}
	ak, err := os.ReadFile(filepath.Join(root, "home/alex/.ssh/authorized_keys"))
	if err != nil || !strings.HasPrefix(string(ak), "ssh-ed25519 AAAAC3") {
		t.Errorf("authorized_keys %q %v", ak, err)
	}
	if st, err := os.Stat(filepath.Join(root, "home/alex/.ssh")); err != nil || st.Sys().(*syscall.Stat_t).Uid != 1001 {
		t.Errorf("~/.ssh owner: %v", err)
	}
	if h, _ := os.ReadFile(filepath.Join(root, "etc/hostname")); string(h) != "dev-box\n" {
		t.Errorf("hostname %q", h)
	}
	check := exec.Command("/usr/sbin/visudo", "-c")
	check.SysProcAttr = &syscall.SysProcAttr{Chroot: root}
	check.Dir = "/"
	if out, err := reapedOutput(check); err != nil {
		t.Errorf("visudo: %v\n%s", err, out)
	}
	if out, err := reapedOutput(exec.Command("chroot", root, "/usr/bin/id", "alex")); err != nil || !strings.Contains(string(out), "(sudo)") {
		t.Errorf("id alex: %s %v", out, err)
	}
	debs, _ := filepath.Glob(filepath.Join(root, debCacheDir, "*.deb"))
	if len(debs) > 0 {
		t.Errorf("%d downloads left in the cache", len(debs))
	}
	if _, err := os.Lstat(filepath.Join(root, dpkgInstallConfig)); !os.IsNotExist(err) {
		t.Errorf("the dpkg setting of the install is left: %v", err)
	}
	// apt's own folder in the cache is still there.
	if _, err := os.Stat(filepath.Join(root, debCacheDir, "partial")); err != nil {
		t.Error(err)
	}
	// A second start finds the system and does nothing.
	if err := InstallSystem(root, nil); err != nil {
		t.Fatal(err)
	}
}

// reapedOutput is cmd.CombinedOutput while Reap runs, which would otherwise
// collect cmd before its own Wait does.
func reapedOutput(cmd *exec.Cmd) ([]byte, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	cmd.Stdout, cmd.Stderr = w, w
	err = runChild(cmd)
	w.Close()
	out, _ := io.ReadAll(r)
	return out, err
}

func testUpstream(t *testing.T) Upstream {
	proxy := os.Getenv("HTTPS_PROXY")
	return func(host string, port int) (net.Conn, error) {
		addr := net.JoinHostPort(host, fmt.Sprint(port))
		if proxy == "" {
			return net.Dial("tcp", addr)
		}
		u, err := url.Parse(proxy)
		if err != nil {
			return nil, err
		}
		c, err := net.Dial("tcp", u.Host)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil || resp.StatusCode != 200 {
			c.Close()
			return nil, fmt.Errorf("proxy refused %s: %v %v", addr, resp, err)
		}
		return c, nil
	}
}
