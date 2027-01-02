package agent

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"scuro/internal/chansec"
	"scuro/internal/proto"
	"scuro/internal/systemlist"
)

func TestStartInstallLeavesForeignDataAlone(t *testing.T) {
	root := t.TempDir()
	os.Mkdir(filepath.Join(root, "lost+found"), 0o700)
	if err := startInstall(root); err != nil {
		t.Fatalf("empty vault: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, systemInstallingMark)); err != nil {
		t.Fatal("no install mark")
	}

	// An unfinished install is cleared and started again.
	os.MkdirAll(filepath.Join(root, "usr/bin"), 0o755)
	os.WriteFile(filepath.Join(root, "usr/bin/half"), []byte("x"), 0o755)
	if err := startInstall(root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "usr")); !os.IsNotExist(err) {
		t.Fatal("unfinished install not cleared")
	}
	if _, err := os.Stat(filepath.Join(root, "lost+found")); err != nil {
		t.Fatal("lost+found removed")
	}

	// Files with no install mark are someone's data.
	other := t.TempDir()
	os.WriteFile(filepath.Join(other, "notes.txt"), []byte("mine"), 0o644)
	err := startInstall(other)
	if err == nil || !strings.Contains(err.Error(), "It was not changed") {
		t.Fatalf("got %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(other, "notes.txt")); string(b) != "mine" {
		t.Fatal("data changed")
	}
}

func TestFinishInstallMarksTheSystem(t *testing.T) {
	root := t.TempDir()
	if err := startInstall(root); err != nil {
		t.Fatal(err)
	}
	disk, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	if err := finishInstall(disk, root, &systemlist.Config{Suite: "trixie"}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(root, systemInstalledMark))
	if err != nil || !strings.Contains(string(b), "suite=trixie") {
		t.Fatalf("mark %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(root, systemInstallingMark)); !os.IsNotExist(err) {
		t.Fatal("install mark left")
	}
}

// A system that is not on the disk must not be marked as installed.
func TestFinishInstallNeedsTheDisk(t *testing.T) {
	root := t.TempDir()
	if err := startInstall(root); err != nil {
		t.Fatal(err)
	}
	disk, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	disk.Close()
	if err := finishInstall(disk, root, &systemlist.Config{Suite: "trixie"}); err == nil {
		t.Fatal("installed without a sync")
	}
	if _, err := os.Stat(filepath.Join(root, systemInstalledMark)); !os.IsNotExist(err) {
		t.Fatal("marked as installed")
	}
	if _, err := os.Stat(filepath.Join(root, systemInstallingMark)); err != nil {
		t.Fatal("no install mark")
	}
}

func TestLayTree(t *testing.T) {
	src, root := t.TempDir(), t.TempDir()
	os.MkdirAll(filepath.Join(src, "etc/apt/apt.conf.d"), 0o755)
	os.WriteFile(filepath.Join(src, "etc/apt/apt.conf.d/50scuro"), []byte("Acquire::https::Proxy \"http://127.0.0.1:3128\";\n"), 0o644)
	os.Symlink("/run/scuro-ca/ca-bundle.pem", filepath.Join(src, "etc/scuro-ca.pem"))
	// A link the system left where the tree writes a file is replaced, not
	// written through.
	os.MkdirAll(filepath.Join(root, "etc/apt/apt.conf.d"), 0o755)
	outside := filepath.Join(t.TempDir(), "outside")
	os.Symlink(outside, filepath.Join(root, "etc/apt/apt.conf.d/50scuro"))
	if err := layTree(src, root); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "etc/apt/apt.conf.d/50scuro")); !strings.Contains(string(b), "3128") {
		t.Fatalf("file %q", b)
	}
	if _, err := os.Stat(outside); !os.IsNotExist(err) {
		t.Fatal("wrote through a link")
	}
	if l, _ := os.Readlink(filepath.Join(root, "etc/scuro-ca.pem")); l != "/run/scuro-ca/ca-bundle.pem" {
		t.Fatalf("link %q", l)
	}
	if err := layTree(filepath.Join(src, "missing"), root); err != nil {
		t.Fatalf("missing tree: %v", err)
	}
}

func TestUnescapeMount(t *testing.T) {
	if got := unescapeMount(`/vault/my\040dir`); got != "/vault/my dir" {
		t.Fatal(got)
	}
}

func TestMachineRootCarriesOnlyAttachedMounts(t *testing.T) {
	data := []byte("1 0 0:1 / / rw - erofs root rw\n" +
		"2 1 0:2 / /data ro - erofs data ro\n" +
		"3 1 0:3 / /scratch rw - ext4 scratch rw\n" +
		"4 1 0:4 / /other rw - tmpfs other rw\n" +
		"5 1 0:5 / /driver ro - erofs driver ro\n")
	want := []string{"/dev", "/proc", "/sys", "/run", "/tmp", "/scratch", "/data", "/driver"}
	if got := machineRootMounts(data); !reflect.DeepEqual(got, want) {
		t.Fatalf("lost attached data/scratch or moved an unrelated path: %v", got)
	}
	root := t.TempDir()
	if _, err := machineMountpoint(root, "/data"); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if err := os.Symlink(out, filepath.Join(root, "models")); err != nil {
		t.Fatal(err)
	}
	if _, err := machineMountpoint(root, "/models"); err == nil {
		t.Fatal("followed a machine-controlled mountpoint symlink")
	}
}

func TestHostName(t *testing.T) {
	peer, login := &chansec.Peer{Name: "web"}, &proto.Login{Name: "alex", Hostname: "web"}
	for _, c := range []struct {
		peer  *chansec.Peer
		login *proto.Login
		want  string
	}{{peer, login, "web"}, {peer, nil, "web"}, {nil, login, "web"}, {nil, nil, "localhost"}} {
		if got := hostName(c.peer, c.login); got != c.want {
			t.Errorf("%v %v: %q", c.peer, c.login, got)
		}
	}
	if os.Geteuid() != 0 {
		t.Skip("setting a host name needs root")
	}
	// The thread has a host name of its own, and Go ends it with this goroutine.
	done := make(chan string)
	go func() {
		runtime.LockOSThread()
		if err := syscall.Unshare(syscall.CLONE_NEWUTS); err != nil {
			done <- "web"
			t.Logf("no host name of its own: %v", err)
			return
		}
		SetHostName(peer)
		name, _ := os.ReadFile("/proc/sys/kernel/hostname")
		done <- strings.TrimSpace(string(name))
	}()
	if got := <-done; got != "web" {
		t.Errorf("the host name is %q", got)
	}
}
