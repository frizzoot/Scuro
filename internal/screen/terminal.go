package screen

import (
	"errors"
	"io"
	"sync"
	"time"
)

// Program is a command that has a terminal. Read is its output and Write its
// input. Wait returns its exit status, after the end of the output.
type Program interface {
	io.ReadWriteCloser
	Resize(cols, rows int) error
	Wait() (exit int, err error)
}

const (
	// maxInput is how much input waits for a program that does not read it.
	maxInput = 1 << 20
	// keyRoom is the part of it that the replies of the screen leave to the user.
	keyRoom = 64 << 10
	// maxWrite is how much of it is on its way at once.
	maxWrite = 32 << 10
	// holdLimit is how long a program can ask to show its changes later.
	holdLimit = 150 * time.Millisecond
)

// ErrInputFull is input for a program that does not read what it got before.
var ErrInputFull = errors.New("the program does not read its input")

// Terminal joins a screen to a program. All its methods can be used at the same time.
type Terminal struct {
	program Program
	changed chan struct{}
	done    chan struct{}
	exit    int
	err     error

	mu     sync.Mutex
	screen *Screen
	back   int // how many lines the view is above the newest ones
	held   time.Time
	input  []byte // waits for the program
	sent   int    // how much more is on its way to the program
	typed  *sync.Cond
	ended  bool
	size   [2]int // what the program is to have
	sizing bool   // tellSize runs
}

// Start shows the program on a screen of this size, which the program has already.
func Start(p Program, cols, rows int) *Terminal {
	t := &Terminal{program: p, screen: New(cols, rows), changed: make(chan struct{}, 1), done: make(chan struct{})}
	t.typed = sync.NewCond(&t.mu)
	t.change()
	go t.read()
	go t.write()
	return t
}

func (t *Terminal) change() {
	select {
	case t.changed <- struct{}{}:
	default:
	}
}

func (t *Terminal) read() {
	buf := make([]byte, 32<<10)
	for {
		n, err := t.program.Read(buf)
		t.mu.Lock()
		if n > 0 {
			before := t.screen.Scrolled()
			t.screen.Write(buf[:n])
			if t.back > 0 { // the view stays at its text
				t.back += int(t.screen.Scrolled() - before)
			}
			t.back = min(t.back, t.screen.History())
			if !t.screen.Holding() {
				t.held = time.Time{}
			} else if t.held.IsZero() {
				t.held = time.Now()
			}
			// A program that does not read its input loses these replies, each as
			// a whole. They do not move the view, unlike what the user types.
			t.queue(t.screen.Replies(), maxInput-keyRoom)
		}
		if err != nil {
			t.ended = true
			t.typed.Signal()
		}
		t.mu.Unlock()
		t.change()
		if err != nil {
			break
		}
	}
	t.exit, t.err = t.program.Wait()
	close(t.done)
	t.change()
}

func (t *Terminal) write() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for {
		for len(t.input) == 0 && !t.ended {
			t.typed.Wait()
		}
		if t.ended {
			return
		}
		b := t.input[:min(len(t.input), maxWrite)]
		if t.input = t.input[len(b):]; len(t.input) == 0 {
			t.input = nil
		}
		t.sent = len(b)
		t.mu.Unlock()
		_, err := t.program.Write(b)
		t.mu.Lock()
		t.sent = 0
		if err != nil {
			t.ended = true // its output says how it ended
			return
		}
	}
}

// queue gives input to the program if no more than room then waits for it.
func (t *Terminal) queue(b []byte, room int) bool {
	if t.sent+len(t.input)+len(b) > room {
		return false
	}
	t.input = append(t.input, b...)
	t.typed.Signal()
	return true
}

// send gives input of the user to the program, and shows the newest lines again.
func (t *Terminal) send(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	if t.back != 0 {
		t.back = 0
		t.change()
	}
	if !t.queue(b, maxInput) {
		return ErrInputFull
	}
	return nil
}

// Key sends a key.
func (t *Terminal) Key(k Key) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.send(t.screen.Key(k))
}

// Type sends typed text.
func (t *Terminal) Type(text string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.send(Typed(text))
}

// Paste sends text from the clipboard. The caller asks the user first if the
// text has more than one line.
func (t *Terminal) Paste(text string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.send(t.screen.Paste(text))
}

// Resize gives the program another size. It does not wait for the program.
func (t *Terminal) Resize(cols, rows int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.size = [2]int{limit(cols, MaxCols), limit(rows, MaxRows)}
	t.screen.Resize(t.size[0], t.size[1])
	t.back = min(t.back, t.screen.History())
	t.change()
	if !t.sizing {
		t.sizing = true
		go t.tellSize()
	}
}

// tellSize tells the program its newest size. It can wait behind input that the
// program does not read.
func (t *Terminal) tellSize() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for told := ([2]int{}); told != t.size; {
		told = t.size
		t.mu.Unlock()
		t.program.Resize(told[0], told[1]) // an error ends its output too
		t.mu.Lock()
	}
	t.sizing = false
}

// Scroll moves the view up by n lines of the history, or down by -n. A
// full-screen program has none, and gets arrow keys.
func (t *Terminal) Scroll(n int) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.screen.Alternate() {
		k := Key{Name: "ArrowUp"}
		if n < 0 {
			k.Name, n = "ArrowDown", -n
		}
		var b []byte
		for range min(n, MaxRows) {
			b = append(b, t.screen.Key(k)...)
		}
		return t.send(b)
	}
	t.back = min(max(t.back+min(max(n, -maxHistory), maxHistory), 0), t.screen.History())
	t.change()
	return nil
}

// Frame is what the terminal shows.
type Frame struct {
	Lines         []Line // all lines of the view
	Cols          int
	CursorCol     int
	CursorRow     int
	CursorVisible bool // not below the view
	Back, History int  // the lines below the view, and all lines that left the top
	Alternate     bool
}

// Frame returns the view, and false while the program asks to show its changes
// later. Changed then tells when to ask again.
func (t *Terminal) Frame() (Frame, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.held.IsZero() && !t.ended {
		if wait := holdLimit - time.Since(t.held); wait > 0 {
			time.AfterFunc(wait, t.change)
			return Frame{}, false
		}
	}
	s := t.screen
	cols, rows := s.Size()
	f := Frame{Cols: cols, Lines: make([]Line, rows), Back: t.back, History: s.History(), Alternate: s.Alternate()}
	for y := range rows {
		f.Lines[y] = s.Line(y - t.back)
	}
	f.CursorCol, f.CursorRow, f.CursorVisible = s.Cursor()
	if f.CursorRow += t.back; f.CursorRow >= rows {
		f.CursorRow, f.CursorVisible = rows-1, false
	}
	return f, true
}

// Changed gets a value after each change, one for several of them.
func (t *Terminal) Changed() <-chan struct{} { return t.changed }

// Done is closed when the program has ended and all its output is on the screen.
func (t *Terminal) Done() <-chan struct{} { return t.done }

// Result is how the program ended, after Done.
func (t *Terminal) Result() (exit int, err error) { return t.exit, t.err }

// Close ends the program if it runs.
func (t *Terminal) Close() error { return t.program.Close() }
