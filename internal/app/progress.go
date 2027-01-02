package app

import (
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// SpinFrames is the turning mark, shared with the dashboard.
var SpinFrames = [...]string{"|", "/", "-", "\\"}

const (
	SpinEvery = 120 * time.Millisecond
	// A wait shorter than this shows nothing, so quick commands do not flicker.
	spinDelay = 250 * time.Millisecond
	// The time a task has taken is shown once it is worth reading.
	SpinElapsedAfter = 3 * time.Second
)

// progressOn says whether activity lines may be drawn on f.
func progressOn(f *os.File) bool {
	if os.Getenv("SCURO_NO_PROGRESS") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	return term.IsTTY(f)
}

// BusyLine is one activity line. A nil *busyLine is valid and does nothing,
// which is what uiBusy returns when there is no terminal.
type BusyLine struct {
	mu    sync.Mutex
	out   io.Writer
	color bool
	width func() int
	text  string
	start time.Time
	shown bool
	stop  chan struct{}
	once  sync.Once // closes stop
	done  chan struct{}
}

// BusyQuiet is set while a full-screen view (the dashboard, the panel) owns the
// terminal: it shows activity itself, and a line drawn under it would spoil it.
var BusyQuiet atomic.Bool

// UIBusy starts an activity line on stderr. Stop it before printing a result.
func UIBusy(format string, a ...any) *BusyLine {
	if BusyQuiet.Load() || !progressOn(os.Stderr) {
		return nil
	}
	width := func() int { w, _ := term.TermSize(int(os.Stderr.Fd())); return w }
	return StartBusy(os.Stderr, term.UseColor(os.Stderr), width, spinDelay, SpinEvery, fmt.Sprintf(format, term.SafeArgs(a)...))
}

func StartBusy(out io.Writer, color bool, width func() int, delay, every time.Duration, text string) *BusyLine {
	b := &BusyLine{out: out, color: color, width: width, text: term.Sentence(term.Tidy(text)), start: time.Now(),
		stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(b.done)
		select {
		case <-b.stop:
			return
		case <-time.After(delay):
		}
		t := time.NewTicker(every)
		defer t.Stop()
		for frame := 1; ; frame++ { // the first mark shown is "/"
			b.mu.Lock()
			b.draw(frame)
			b.mu.Unlock()
			select {
			case <-b.stop:
				return
			case <-t.C:
			}
		}
	}()
	return b
}

// draw writes the line in place. The caller holds mu.
func (b *BusyLine) draw(frame int) {
	line := SpinFrames[frame%len(SpinFrames)] + " " + b.text
	if d := time.Since(b.start); d >= SpinElapsedAfter {
		line += "  " + term.ShortDuration(d)
	}
	// Never wrap: a wrapped line cannot be redrawn in place.
	if w := b.width(); w > 1 {
		if r := []rune(line); len(r) > w-1 {
			line = string(r[:w-1])
		}
	}
	if b.color {
		line = term.AnsiDim + line + term.AnsiOff
	}
	io.WriteString(b.out, "\r"+line+"\033[K")
	b.shown = true
}

// erase removes the line from the terminal. The caller holds mu.
func (b *BusyLine) erase() {
	if b.shown {
		io.WriteString(b.out, "\r\033[K")
		b.shown = false
	}
}

// Set changes what the line says (the next step of the same task).
func (b *BusyLine) Set(format string, a ...any) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.text = term.Sentence(term.Tidy(fmt.Sprintf(format, term.SafeArgs(a)...)))
	b.mu.Unlock()
}

// Stop ends the line and erases it. It may be called more than once.
func (b *BusyLine) Stop() {
	if b == nil {
		return
	}
	b.once.Do(func() { close(b.stop) })
	<-b.done
	b.mu.Lock()
	b.erase()
	b.mu.Unlock()
}

// Writer wraps w for a program that runs while the line shows: the line is
// erased before each write, so its output starts on a clean line.
func (b *BusyLine) Writer(w io.Writer) io.Writer {
	if b == nil {
		return w
	}
	return busyWriter{b, w}
}

type busyWriter struct {
	b *BusyLine
	w io.Writer
}

func (bw busyWriter) Write(p []byte) (int, error) {
	bw.b.mu.Lock()
	defer bw.b.mu.Unlock()
	bw.b.erase()
	return bw.w.Write(p)
}

// OpBusy says what a daemon request is doing, for the activity line.
func OpBusy(req helperipc.Request) string {
	name := req.Name
	verb := map[string]string{
		helperipc.OpStart:         "Starting the VM",
		helperipc.OpStartSaved:    "Starting",
		helperipc.OpStop:          "Stopping",
		helperipc.OpRestart:       "Restarting",
		helperipc.OpControlStatus: "Reading the network block and VM pause",
		helperipc.OpControl:       "Changing the network block or VM pause",
		helperipc.OpPause:         "Pausing",
		helperipc.OpResume:        "Resuming",
		helperipc.OpClone:         "Cloning",
		helperipc.OpClonePlan:     "Checking the copy of",
		helperipc.OpCreate:        "Saving the new VM",
		helperipc.OpLabel:         "Changing the label of",
		helperipc.OpHostname:      "Choosing a hostname",
		helperipc.OpRemove:        "Removing",
		helperipc.OpApply:         "Applying the policy",
		helperipc.OpNetActivity:   "Reading the network activity of",
		helperipc.OpAllowRead:     "Adding the rule to",
		helperipc.OpAttest:        "Attesting",
		helperipc.OpImageRemove:   "Deleting the image",
		helperipc.OpImageSign:     "Installing the signature of",
		helperipc.OpVaultRemove:   "Deleting the vault of",
		helperipc.OpVaultShow:     "Reading the vault of",
		helperipc.OpVaultUpgrade:  "Running a maintenance boot of",
		helperipc.OpDiskRemove:    "Deleting the disk of",
	}[req.Op]
	switch {
	case verb == "":
		return "Waiting for the daemon"
	case name == "" || req.Op == helperipc.OpStart || req.Op == helperipc.OpApply || req.Op == helperipc.OpCreate:
		return verb
	}
	return verb + " " + name
}

// DaemonCall sends req to the daemon with an activity line while it waits.
func DaemonCall(req helperipc.Request) (*helperipc.Response, error) {
	b := UIBusy("%s", OpBusy(req))
	defer b.Stop()
	return daemon.Call(DaemonSocket, req)
}
