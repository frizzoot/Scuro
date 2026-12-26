package agent

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// inReaperProcess runs the calling test again in a process of its own, where
// the reaper collects every process, orphans included, as in a guest. It
// returns true in that process.
func inReaperProcess(t *testing.T) bool {
	t.Helper()
	if os.Getenv("SCURO_TEST_REAPER") == t.Name() {
		const setChildSubreaper = 36
		if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, setChildSubreaper, 1, 0); e != 0 {
			t.Fatal(e)
		}
		go Reap()
		return true
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.timeout=60s")
	cmd.Env = append(os.Environ(), "SCURO_TEST_REAPER="+t.Name())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return false
}

// childStatus runs a shell command as the agent runs its children.
func childStatus(script string) (syscall.WaitStatus, error) {
	cmd := exec.Command("/bin/sh", "-c", script)
	done, err := startChild(cmd, cmd.Start)
	if err != nil {
		return 0, err
	}
	select {
	case st := <-done:
		return st, nil
	case <-time.After(20 * time.Second):
		return 0, fmt.Errorf("%q: its exit status never arrived", script)
	}
}

const orphans = "i=0; while [ $i -lt 300 ]; do (true &); i=$((i+1)); done"

func TestReaperForgetsOrphans(t *testing.T) {
	if !inReaperProcess(t) {
		return
	}
	for range 6 {
		if _, err := childStatus(orphans); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 20 {
		st, err := childStatus(fmt.Sprintf("exit %d", i))
		if err != nil || !st.Exited() || st.ExitStatus() != i {
			t.Fatalf("exit %d after 1800 orphans: status %v, %v", i, st, err)
		}
	}
	children.mu.Lock()
	defer children.mu.Unlock()
	if len(children.early) != 0 || len(children.waiting) != 0 || children.starting != 0 {
		t.Errorf("left behind: %d early, %d waiting, %d starting", len(children.early), len(children.waiting), children.starting)
	}
}

func TestReaperGivesEachChildItsOwnStatus(t *testing.T) {
	if !inReaperProcess(t) {
		return
	}
	var wg sync.WaitGroup
	for w := range 8 {
		wg.Go(func() {
			for i := range 25 {
				script, want := fmt.Sprintf("exit %d", w*25+i), w*25+i
				if w == 0 {
					script, want = "i=0; while [ $i -lt 20 ]; do (true &); i=$((i+1)); done; exit 3", 3
				}
				st, err := childStatus(script)
				if err != nil || !st.Exited() || st.ExitStatus() != want {
					t.Errorf("%q: status %v, %v", script, st, err)
				}
			}
		})
	}
	wg.Wait()
}

func TestRunChildFor(t *testing.T) {
	if !inReaperProcess(t) {
		return
	}
	if err := runChildFor(exec.Command("/bin/sh", "-c", "exit 0"), time.Minute); err != nil {
		t.Error(err)
	}
	if err := runChild(exec.Command("/bin/sh", "-c", "exit 4")); err == nil || !strings.Contains(err.Error(), "exit status") {
		t.Errorf("exit 4: %v", err)
	}
	if err := runChild(exec.Command("/nonexistent")); err == nil {
		t.Error("a missing program ran")
	}
	begin := time.Now()
	if err := runChildFor(exec.Command("/bin/sleep", "50"), 100*time.Millisecond); err == nil || time.Since(begin) > 20*time.Second {
		t.Errorf("a program past its limit: %v after %v", err, time.Since(begin))
	}
}
