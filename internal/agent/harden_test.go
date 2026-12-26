package agent

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func TestCheckHardened(t *testing.T) {
	good := "NoNewPrivs=1 CapInh=0000000000000000 CapPrm=0000000000000000 CapEff=0000000000000000 CapBnd=0000000000000000 CapAmb=0000000000000000 Uid=1000,1000,1000,1000 Gid=1000,1000,1000,1000"
	if err := checkHardened(good); err != nil {
		t.Fatalf("good status refused: %v", err)
	}
	for _, bad := range []string{
		strings.Replace(good, "NoNewPrivs=1", "NoNewPrivs=0", 1),
		strings.Replace(good, "CapBnd=0000000000000000", "CapBnd=000001ffffffffff", 1),
		strings.Replace(good, "CapEff=0000000000000000", "CapEff=0000000000000400", 1),
		strings.Replace(good, "CapInh=0000000000000000", "CapInh=junk", 1),
		strings.Replace(good, "Uid=1000,1000,1000,1000", "Uid=1000,0,1000,1000", 1),
		strings.Replace(good, "Gid=1000,1000,1000,1000", "Gid=0,0,0,0", 1),
	} {
		if err := checkHardened(bad); err == nil {
			t.Errorf("bad status accepted: %s", bad)
		}
	}
}

// TestStartRestricted starts a real child the way StartWorkload does (as an
// unprivileged user, from the restricted thread) and checks its privileges.
// It needs root, which a CI container usually has.
func TestStartRestricted(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to switch user and drop capabilities")
	}
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep binary")
	}
	cmd := exec.Command(sleep, "5")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:     true,
		Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}},
	}
	if err := startRestricted(cmd.Start); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	if _, err := confirmHardened(cmd.Process.Pid); err != nil {
		t.Fatal(err)
	}
	if _, err := confirmHardened(os.Getpid()); err == nil {
		t.Fatal("a process with all its privileges passed as restricted")
	}
	short := exec.Command(sleep, "0")
	if err := short.Run(); err != nil {
		t.Fatal(err)
	}
	if _, err := confirmHardened(short.Process.Pid); err != nil {
		t.Fatalf("a process that has ended already: %v", err)
	}

	// The restriction must not leak to other threads of this process.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	b, err := os.ReadFile("/proc/thread-self/status")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "NoNewPrivs:\t0") {
		t.Errorf("caller thread got no_new_privs:\n%s", b)
	}
	if strings.Contains(string(b), "CapBnd:\t0000000000000000") {
		t.Errorf("caller thread lost its bounding set:\n%s", b)
	}
}
