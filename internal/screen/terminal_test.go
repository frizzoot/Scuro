package screen

import (
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// fake is a program whose output the test writes.
type fake struct {
	io.Reader
	out   *io.PipeWriter
	mu    sync.Mutex
	in    strings.Builder
	stuck chan struct{} // not nil: it does not read its input before this is closed
	lives bool          // then it reads again, and does not end
	size  [2]int
}

func newFake() *fake {
	r, w := io.Pipe()
	return &fake{Reader: r, out: w}
}

func (f *fake) Write(b []byte) (int, error) {
	if f.stuck != nil {
		if <-f.stuck; !f.lives {
			return 0, io.ErrClosedPipe
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.in.Write(b)
}

func (f *fake) got() string {
	synctest.Wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	defer f.in.Reset()
	return f.in.String()
}

func (f *fake) Resize(cols, rows int) error { f.size = [2]int{cols, rows}; return nil }
func (f *fake) Wait() (int, error)          { return 3, nil }
func (f *fake) Close() error                { return f.out.Close() }

func TestTerminal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newFake()
		term := Start(p, 10, 3)
		write := func(out string) {
			io.WriteString(p.out, out)
			synctest.Wait() // until the terminal has read all of it
		}
		<-term.Changed() // the empty screen
		write("1\r\n2\r\n3\r\n4\r\n5\x1b[6n")
		<-term.Changed()
		if got := p.got(); got != "\x1b[3;2R" {
			t.Errorf("the program got %q", got)
		}
		text := func() string {
			t.Helper()
			synctest.Wait()
			f, ok := term.Frame()
			if !ok {
				return "held"
			}
			var b strings.Builder
			for _, l := range f.Lines {
				b.WriteString(l.Text() + "|")
			}
			return b.String()
		}
		if got := text(); got != "3|4|5|" {
			t.Error(got)
		}

		// The view stays at its text while new lines come, and input ends that.
		term.Scroll(1)
		write("\r\n6\r\n7")
		if f, _ := term.Frame(); text() != "2|3|4|" || f.Back != 3 || f.History != 4 || f.CursorVisible {
			t.Errorf("%q %+v", text(), f)
		}
		term.Scroll(100)
		if text() != "1|2|3|" {
			t.Error(text())
		}
		term.Scroll(-3)
		if f, _ := term.Frame(); text() != "4|5|6|" || f.CursorRow != 2 || f.CursorVisible {
			t.Errorf("%q %+v", text(), f)
		}
		term.Type("x\n")
		term.Key(Key{Name: "Enter"})
		term.Paste("a\nb")
		if got := p.got(); got != "x\ra\rb" || text() != "5|6|7|" {
			t.Errorf("%q %q", got, text())
		}

		// A full-screen program scrolls by itself.
		write("\x1b[?1049h\x1b[?1h")
		term.Resize(20, 4)
		term.Scroll(2)
		term.Scroll(-1)
		if got := p.got(); got != "\x1bOA\x1bOA\x1bOB" || p.size != [2]int{20, 4} {
			t.Errorf("%q %v", got, p.size)
		}

		// A program can hold its changes, but not for long.
		write("\x1b[?2026hpart")
		if text() != "held" {
			t.Error("a part of a change shows")
		}
		for range term.Changed() {
			if _, ok := term.Frame(); ok {
				break
			}
		}
		write("s\x1b[?2026l")
		if got := text(); !strings.Contains(got, "parts|") {
			t.Error(got)
		}

		write("\x1b[?2026h!")
		p.out.Close()
		<-term.Done()
		if exit, err := term.Result(); exit != 3 || err != nil || !strings.Contains(text(), "parts!|") {
			t.Error(exit, err, text())
		}
	})
}

func TestTerminalWithoutReader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newFake()
		p.stuck = make(chan struct{})
		term := Start(p, 10, 3)
		term.Type("x")
		synctest.Wait()
		if err := term.Paste(strings.Repeat("x", maxInput-1)); err != nil {
			t.Error(err)
		}
		if err := term.Type("x"); !errors.Is(err, ErrInputFull) {
			t.Error(err)
		}
		io.WriteString(p.out, "its output still shows")
		synctest.Wait()
		if f, _ := term.Frame(); f.Lines[0].Text() != "its output" {
			t.Error(f.Lines[0])
		}
		close(p.stuck)
		p.out.Close()
		<-term.Done()
		time.Sleep(time.Second)
	})
}

// The screen answers a program that writes and does not read. The answers have the
// limit of all input, leave room for the user, and do not move the view.
func TestTerminalLimitsItsReplies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const ask, reply = "\x1b[6n", "\x1b[3;1R"
		p := newFake()
		p.stuck, p.lives = make(chan struct{}), true
		term := Start(p, 10, 3)
		waiting := func() int {
			synctest.Wait()
			term.mu.Lock()
			defer term.mu.Unlock()
			return term.sent + len(term.input)
		}
		io.WriteString(p.out, "1\r\n2\r\n3\r\n4\r\n")
		synctest.Wait()
		term.Scroll(2)
		for range 3 * maxInput / 100 / len(reply) {
			io.WriteString(p.out, strings.Repeat(ask, 100))
		}
		if n := waiting(); n > maxInput-keyRoom || n < maxInput-keyRoom-1024 {
			t.Errorf("%d bytes of replies wait", n)
		}
		if f, _ := term.Frame(); f.Back != 2 {
			t.Errorf("the replies moved the view to %d", f.Back)
		}
		if err := term.Type("typed"); err != nil {
			t.Error(err)
		}
		room := maxInput - waiting()
		if err := term.Paste(strings.Repeat("y", room)); err != nil || waiting() != maxInput {
			t.Errorf("%d bytes wait: %v", waiting(), err)
		}
		io.WriteString(p.out, ask)
		if n := waiting(); n != maxInput {
			t.Errorf("%d bytes wait, the limit is %d", n, maxInput)
		}

		close(p.stuck)
		got := p.got()
		replies, after, _ := strings.Cut(got, "typed")
		if len(got) != maxInput || strings.Trim(after, "y") != "" || strings.ReplaceAll(replies, reply, "") != "" {
			t.Errorf("the program got %d bytes, with %.100q after the replies", len(got), after)
		}
		term.Type("more")
		io.WriteString(p.out, ask)
		if got := p.got(); got != "more"+reply {
			t.Errorf("then %q", got)
		}
		p.out.Close()
		<-term.Done()
	})
}
