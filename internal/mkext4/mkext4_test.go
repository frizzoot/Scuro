package mkext4

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func image(t *testing.T, size int64, opt Options) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "disk.img")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	if err := Make(f, opt); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPlan(t *testing.T) {
	if _, err := plan(1 << 20); err == nil {
		t.Error("1 MiB accepted")
	}
	l, err := plan(1 << 30)
	if err != nil || l.groups != 8 || l.ipg != 8192 || l.itBlocks != 256 {
		t.Errorf("1 GiB: %+v %v", l, err)
	}
	// A last group too small for its own tables is dropped.
	l, err = plan(int64(blocksPerGroup+10) * blockSize)
	if err != nil || l.groups != 1 || l.blocks != blocksPerGroup {
		t.Errorf("tiny tail: %+v %v", l, err)
	}
	for g, want := range map[uint32]bool{0: true, 1: true, 2: false, 3: true, 4: false, 5: true, 7: true, 9: true, 25: true, 27: true, 49: true, 6: false, 8: false} {
		if hasBackup(g) != want {
			t.Errorf("hasBackup(%d) = %v", g, !want)
		}
	}
}

func TestBadOptions(t *testing.T) {
	f, _ := os.Create(filepath.Join(t.TempDir(), "x"))
	defer f.Close()
	f.Truncate(8 << 20)
	if err := Make(f, Options{UID: -1}); err == nil {
		t.Error("negative uid accepted")
	}
	if err := Make(f, Options{Label: strings.Repeat("x", 17)}); err == nil {
		t.Error("long label accepted")
	}
}

// The real checkers: e2fsck must find nothing wrong.
func TestE2fsck(t *testing.T) {
	if _, err := exec.LookPath("e2fsck"); err != nil {
		t.Skip("no e2fsck")
	}
	for _, size := range []int64{16 << 20, 300 << 20, 1 << 30, 5 << 30} {
		p := image(t, size, Options{UID: 1000, GID: 1000, Label: "scratch"})
		out, err := exec.Command("e2fsck", "-fn", p).CombinedOutput()
		if err != nil {
			t.Errorf("%d MiB: e2fsck: %v\n%s", size>>20, err, out)
		}
	}
}

// The kernel must mount it and let the owner use it.
func TestMount(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	for _, tool := range []string{"losetup", "mount", "umount"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("no " + tool)
		}
	}
	p := image(t, 300<<20, Options{UID: 4321, GID: 8765})
	out, err := exec.Command("losetup", "-f", "--show", p).CombinedOutput()
	if err != nil {
		t.Skipf("no loop device: %s", out)
	}
	loop := strings.TrimSpace(string(out))
	defer exec.Command("losetup", "-d", loop).Run()
	mnt := t.TempDir()
	if out, err := exec.Command("mount", "-t", "ext4", loop, mnt).CombinedOutput(); err != nil {
		t.Skipf("cannot mount ext4 here: %s", out)
	}
	defer exec.Command("umount", mnt).Run()
	var uid, gid int
	if o, err := exec.Command("stat", "-c", "%u %g %a", mnt).Output(); err != nil {
		t.Fatal(err)
	} else if _, err := fmt.Sscan(string(o), &uid, &gid); err != nil || uid != 4321 || gid != 8765 {
		t.Errorf("root owner %q", o)
	}
	big := make([]byte, 20<<20)
	for i := range big {
		big[i] = byte(i)
	}
	if err := os.WriteFile(filepath.Join(mnt, "big"), big, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(mnt, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 500; i++ {
		if err := os.Mkdir(filepath.Join(mnt, "d", fmt.Sprintf("sub-%04d", i)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(filepath.Join(mnt, "big"))
	if err != nil || len(got) != len(big) || got[12345] != big[12345] {
		t.Errorf("read back: %v", err)
	}
	if out, err := exec.Command("umount", mnt).CombinedOutput(); err != nil {
		t.Fatalf("umount: %s", out)
	}
	if out, err := exec.Command("e2fsck", "-fn", p).CombinedOutput(); err != nil {
		t.Errorf("e2fsck after use: %v\n%s", err, out)
	}
}
