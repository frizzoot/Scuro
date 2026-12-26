package cli

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// lockedBuf is a buffer the activity line and the test may both touch.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestBusyLineDrawsAndErases(t *testing.T) {
	var out lockedBuf
	b := app.StartBusy(&out, false, func() int { return 80 }, 0, time.Millisecond, "stopping web.")
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(out.String(), "- Stopping web") && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	var stops sync.WaitGroup
	for range 8 { // more than once, and at the same time, is fine
		stops.Go(b.Stop)
	}
	stops.Wait()
	got := out.String()
	if !strings.HasPrefix(got, "\r/ Stopping web\033[K") {
		t.Errorf("the first frame is the mark and the tidied text: %q", got[:min(len(got), 40)])
	}
	if !strings.Contains(got, "\r- Stopping web") {
		t.Errorf("the mark turns: %q", got[:min(len(got), 80)])
	}
	if !strings.HasSuffix(got, "\r\033[K") {
		t.Errorf("Stop erases the line: %q", got[max(len(got)-20, 0):])
	}
	if strings.Contains(got, "\n") {
		t.Error("the line never moves down")
	}
}

func TestBusyLineQuickTaskShowsNothing(t *testing.T) {
	var out lockedBuf
	b := app.StartBusy(&out, false, func() int { return 80 }, time.Hour, time.Millisecond, "listing")
	b.Stop()
	if out.String() != "" {
		t.Errorf("a task shorter than the delay drew %q", out.String())
	}
}

func TestBusyLineFitsTheWindowAndYieldsToOutput(t *testing.T) {
	var out, prog lockedBuf
	b := app.StartBusy(&out, false, func() int { return 12 }, 0, time.Hour, "converting a very large disk")
	deadline := time.Now().Add(2 * time.Second)
	for out.String() == "" && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := out.String(); got != "\r/ Convertin\033[K" {
		t.Errorf("cut to the window: %q", got)
	}
	b.Writer(&prog).Write([]byte("qemu-img: failed\n"))
	if got := out.String(); !strings.HasSuffix(got, "\r\033[K") {
		t.Errorf("the line is erased before a program's output: %q", got)
	}
	if prog.String() != "qemu-img: failed\n" {
		t.Errorf("output passed on: %q", prog.String())
	}
	b.Stop()
}

func TestNilBusyLine(t *testing.T) {
	var b *app.BusyLine // what uiBusy returns without a terminal
	b.Set("x")
	b.Stop()
	var out bytes.Buffer
	if b.Writer(&out) != &out {
		t.Error("without a line the writer is the one given")
	}
	if app.UIBusy("in a test there is no terminal") != nil {
		t.Error("no activity line without a terminal")
	}
}

func TestStepText(t *testing.T) {
	for _, c := range []struct {
		i, n int
		want string
	}{
		{1, 4, "[█░░░] 1/4  Signing web"},
		{4, 4, "[████] 4/4  Signing web"},
		{1, 40, "[█░░░░░░░░░] 1/40  Signing web"},
		{40, 40, "[██████████] 40/40  Signing web"},
	} {
		if got := stepText(c.i, c.n, "Signing web"); got != c.want {
			t.Errorf("step %d of %d: %q want %q", c.i, c.n, got, c.want)
		}
	}
}

func TestOpBusyAndDuration(t *testing.T) {
	for _, c := range []struct {
		req  helperipc.Request
		want string
	}{
		{helperipc.Request{Op: helperipc.OpStop, Name: "web"}, "Stopping web"},
		{helperipc.Request{Op: helperipc.OpStart}, "Starting the VM"},
		{helperipc.Request{Op: helperipc.OpList}, "Waiting for the daemon"},
		{helperipc.Request{Op: helperipc.OpImageRemove, Name: "base"}, "Deleting the image base"},
	} {
		if got := app.OpBusy(c.req); got != c.want {
			t.Errorf("%s: %q want %q", c.req.Op, got, c.want)
		}
	}
	if a, b := term.ShortDuration(12*time.Second), term.ShortDuration(125*time.Second); a != "12s" || b != "2m05s" {
		t.Errorf("durations: %q %q", a, b)
	}
}
