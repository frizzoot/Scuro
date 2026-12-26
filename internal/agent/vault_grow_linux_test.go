package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// TestGrowVaultFS formats a real ext4 on a loop device, grows the backing
// file and the device, and checks growVaultFS takes the file system along. It
// needs root, mke2fs and losetup, so it runs only with SCURO_TEST_LOOP=1.
func TestGrowVaultFS(t *testing.T) {
	if os.Getenv("SCURO_TEST_LOOP") == "" || os.Geteuid() != 0 {
		t.Skip("set SCURO_TEST_LOOP=1 and run as root")
	}
	dir := t.TempDir()
	img := filepath.Join(dir, "vault.raw")
	if err := os.Truncate(img, 64<<20); err != nil {
		f, cerr := os.Create(img)
		if cerr != nil {
			t.Fatal(cerr)
		}
		f.Truncate(64 << 20)
		f.Close()
	}
	// Same options as the agent's formatter.
	if out, err := exec.Command("mke2fs", "-q", "-F", "-t", "ext4", "-b", "4096", "-m", "0", "-E", "nodiscard", img).CombinedOutput(); err != nil {
		t.Fatalf("mke2fs: %v %s", err, out)
	}
	out, err := exec.Command("losetup", "-f", "--show", img).Output()
	if err != nil {
		t.Skipf("no loop device: %v", err)
	}
	dev := string(out[:len(out)-1])
	t.Cleanup(func() { exec.Command("losetup", "-d", dev).Run() })
	mnt := filepath.Join(dir, "mnt")
	os.Mkdir(mnt, 0o755)
	if err := syscall.Mount(dev, mnt, "ext4", syscall.MS_NOSUID|syscall.MS_NODEV, ""); err != nil {
		t.Skipf("cannot mount: %v", err)
	}
	t.Cleanup(func() { syscall.Unmount(mnt, syscall.MNT_DETACH) })
	var before syscall.Statfs_t
	syscall.Statfs(mnt, &before)
	// Nothing to do while the device is the size of the file system.
	if err := growVaultFS(dev, mnt); err == syscall.EPERM {
		t.Skip("this container lacks CAP_SYS_RESOURCE, which an online resize needs")
	} else if err != nil {
		t.Fatalf("same size: %v", err)
	}
	if err := os.Truncate(img, 256<<20); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("losetup", "-c", dev).CombinedOutput(); err != nil {
		t.Fatalf("losetup -c: %v %s", err, out)
	}
	if err := growVaultFS(dev, mnt); err != nil {
		t.Fatalf("grow: %v", err)
	}
	var after syscall.Statfs_t
	syscall.Statfs(mnt, &after)
	if got, was := after.Blocks*uint64(after.Bsize), before.Blocks*uint64(before.Bsize); got < 3*was {
		t.Fatalf("file system is %d bytes after growing, was %d", got, was)
	}
}
