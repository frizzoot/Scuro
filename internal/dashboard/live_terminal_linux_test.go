package dashboard

import (
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/pty"
	"scuro/internal/screen"
)

// localShell is a shell on this computer in place of one in a VM.
type localShell struct {
	*os.File
	cmd   *exec.Cmd
	ended chan struct{}
}

func (s *localShell) Resize(cols, rows int) error {
	return pty.Resize(s.File, uint16(cols), uint16(rows))
}

func (s *localShell) Wait() (int, error) {
	s.cmd.Wait()
	close(s.ended)
	return s.cmd.ProcessState.ExitCode(), nil
}

// The whole way of a key: the person's terminal, the loop of the dashboard, a
// program with a terminal of its own, and back to the person's screen.
func TestLiveTerminalInTheLoop(t *testing.T) {
	// The frames, and so the size of the terminal, depend on these two.
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("LC_ALL", "C.UTF-8")
	d := newDemoHost(t)
	var shells []*localShell
	old, socket := openLiveSession, app.DaemonSocket
	t.Cleanup(func() { openLiveSession, app.DaemonSocket = old, socket })
	app.DaemonSocket = t.TempDir() + "/none"
	openLiveSession = func(name, instance string, ssh bool, cols, rows int) (terminalSession, error) {
		master, slave, err := pty.Open(uint16(cols), uint16(rows))
		if err != nil {
			return nil, err
		}
		defer slave.Close()
		cmd := exec.Command("/bin/sh")
		cmd.Env = []string{"PS1=ready$ ", "TERM=xterm-256color", "PATH=" + os.Getenv("PATH")}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		s := &localShell{master, cmd, make(chan struct{})}
		shells = append(shells, s)
		return screen.Start(s, cols, rows), nil
	}

	master, slave := openPTY(t)
	pty.Resize(master, 160, 40)
	finished := make(chan error, 1)
	var running sync.WaitGroup
	running.Go(func() { finished <- runDashboard(d.be, slave, slave, time.Hour, false) })
	// Also a test that fails ends the dashboard before the next one uses the
	// terminal and the hooks.
	t.Cleanup(func() {
		master.Close() // the end of the keys
		ended := make(chan struct{})
		go func() { running.Wait(); close(ended) }()
		soon(t, ended, "the dashboard still runs")
	})
	var mu sync.Mutex
	shown, news := screen.New(160, 40), make(chan struct{}, 1)
	running.Go(func() {
		buf := make([]byte, 64<<10)
		for {
			n, err := master.Read(buf)
			if err != nil {
				return
			}
			mu.Lock()
			shown.Write(buf[:n])
			mu.Unlock()
			select {
			case news <- struct{}{}:
			default:
			}
		}
	})
	text := func() string {
		mu.Lock()
		defer mu.Unlock()
		var b strings.Builder
		_, rows := shown.Size()
		for y := range rows {
			b.WriteString(shown.Line(y).Text() + "\n")
		}
		return b.String()
	}
	limit := 10 * time.Second
	until := func(what string, shows func(screen string) bool) {
		t.Helper()
		for late := time.After(limit); !shows(text()); {
			select {
			case <-news:
			case <-late:
				t.Fatalf("%s on the screen:\n%s", what, text())
			}
		}
	}
	wait := func(want string) {
		t.Helper()
		until("no "+strconv.Quote(want), func(screen string) bool { return strings.Contains(screen, want) })
	}
	// A frame arrives in pieces, so the prompt of a shell that ended can still be
	// there. The keys for the next shell count only when it is open.
	closed := func() {
		t.Helper()
		until("still a prompt", func(screen string) bool { return !strings.Contains(screen, "ready$") })
	}
	send := func(s string) { master.WriteString(s) }

	wait("analysis")
	send("w")
	wait("CONSOLE LOG")
	send("O")
	wait("ready$")
	send("stty size; echo $((6*7))\r")
	wait("30 80")
	wait("42")
	pty.Resize(master, 170, 42)
	syscall.Kill(os.Getpid(), syscall.SIGWINCH)
	mu.Lock()
	shown.Resize(170, 42)
	mu.Unlock()
	// The new size reaches the shell a moment after the keys.
	send("clear; until stty size | grep '^32 8''2$'; do sleep .05; done\r")
	wait("32 82")
	send("seq 20000; echo do''ne\r")
	limit = time.Minute // a slow computer draws the lines for longer than a key takes
	wait("done")
	limit = 10 * time.Second

	// Each character of a typed line.
	send("clear; cat >/dev/null\r")
	time.Sleep(200 * time.Millisecond)
	var took []time.Duration
	for i := range 60 {
		time.Sleep(20 * time.Millisecond)
		at := time.Now()
		send(string(rune('a' + i%26)))
		typed := ""
		for j := range i + 1 {
			typed += string(rune('a' + j%26))
		}
		wait(typed)
		took = append(took, time.Since(at))
	}
	slices.Sort(took)
	t.Logf("from a key to its character: p50 %v, p95 %v", took[30], took[57])

	send("\x03")
	wait("ready$") // until then, the program that ends can read the next keys
	send("\x1b[200~echo one''line\n\x1b[201~")
	wait("Paste 2 lines")
	send("y")
	wait("oneline")
	send("\x1dq")
	wait("Leave Live View")
	send("y")
	wait("Active (")
	closed()
	soon(t, shells[0].ended, "the shell still runs")
	send("wO")
	wait("ready$")
	send("exit\r")
	wait("Shell ended in analysis")
	closed()
	send("O")
	wait("ready$")
	send("\x1d\x03")
	wait("Quit the dashboard")
	send("y")
	select {
	case err := <-finished:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("the dashboard does not quit:\n%s", text())
	}
	if len(shells) != 3 {
		t.Errorf("%d shells", len(shells))
	}
	for _, s := range shells {
		soon(t, s.ended, "a shell still runs")
	}
}

// soon waits for the end of a program.
func soon(t *testing.T, ended <-chan struct{}, late string) {
	t.Helper()
	select {
	case <-ended:
	case <-time.After(30 * time.Second):
		t.Error(late)
	}
}
