package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/screen"
	"scuro/internal/term"
)

// terminalPause is the shortest time between two screens. The first change
// after it shows at once, so a typed character does not wait.
const terminalPause = 33 * time.Millisecond

// maxTerminalInput is the longest line of input, with its line end. It is less
// than the limit of scuro session.
const maxTerminalInput = 1 << 20

// terminalRecord is one line for the client: a screen, or the end.
type terminalRecord struct {
	Schema int    `json:"schema_version"`
	Record string `json:"record"`
	*terminalScreen
	Exit    *int   `json:"exit,omitempty"`
	Message string `json:"message,omitempty"`
}

// terminalScreen has the lines that changed since the last screen.
type terminalScreen struct {
	Cols       int            `json:"cols"`
	Rows       int            `json:"rows"`
	Lines      []terminalLine `json:"lines"`
	Cursor     terminalCursor `json:"cursor"`
	History    int            `json:"history"`
	Back       int            `json:"back"`
	FullScreen bool           `json:"full_screen"`
}

type terminalLine struct {
	Row   int           `json:"row"`
	Runs  []terminalRun `json:"runs"`
	Wraps bool          `json:"wraps,omitempty"`
}

type terminalRun struct {
	Text      string `json:"text"`
	Cols      int    `json:"cols"`
	FG        string `json:"fg,omitempty"`
	BG        string `json:"bg,omitempty"`
	Bold      bool   `json:"bold,omitempty"`
	Dim       bool   `json:"dim,omitempty"`
	Italic    bool   `json:"italic,omitempty"`
	Underline bool   `json:"underline,omitempty"`
	Inverse   bool   `json:"inverse,omitempty"`
	Strike    bool   `json:"strike,omitempty"`
}

type terminalCursor struct {
	Row     int  `json:"row"`
	Col     int  `json:"col"`
	Visible bool `json:"visible"`
}

// terminalInput is one line of the client. Only one of its actions is used.
type terminalInput struct {
	Text  string `json:"text"`
	Paste string `json:"paste"`

	Key   string `json:"key"`
	Ctrl  bool   `json:"ctrl"`
	Alt   bool   `json:"alt"`
	Shift bool   `json:"shift"`

	Scroll int `json:"scroll"`
	Size   *struct {
		Cols int `json:"cols"`
		Rows int `json:"rows"`
	} `json:"size"`
}

// terminalCmd opens a terminal in a VM for a program that shows it, such as
// Scuro Desktop. That program gets characters with styles, and no control
// sequence of the guest.
func terminalCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("terminal", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = flagUsage(fs, stderr)
	asJSON := fs.Bool("json", false, "read input and write screens, one JSON object in each line (required)")
	ssh := fs.Bool("ssh", false, "log in over SSH instead of a shell through the guest agent")
	instance := fs.String("instance", "", "use only the VM instance with this ID")
	cols := fs.Int("cols", 80, "width of the terminal in characters")
	rows := fs.Int("rows", 24, "height of the terminal in characters")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() < 1 || !*asJSON || *ssh && fs.NArg() > 1 || flagGiven(fs, "instance") && !validInstance(*instance) ||
		*cols < 1 || *cols > screen.MaxCols || *rows < 1 || *rows > screen.MaxRows {
		fs.Usage()
		return 2
	}
	m, ok := vmArg(fs.Arg(0), stderr)
	if !ok {
		return 1
	}
	t, err := openTerminal(m.Name, *instance, *ssh, fs.Args()[1:], *cols, *rows)
	if err != nil {
		if !reportDaemonDial(stderr, err) {
			term.UIErr(stderr, term.ErrText(err), execHint(err))
		}
		return 1
	}
	defer t.Close()
	out := terminalWriter{json.NewEncoder(stdout), nil}
	out.SetEscapeHTML(false)
	bad := make(chan error, 1)
	go func() { bad <- readTerminalInput(t, stdin) }()
	for {
		select {
		case err := <-bad:
			if err != nil {
				term.UIErr(stderr, term.ErrText(err))
				return 2
			}
			return 130 // the client is gone
		case <-t.Changed():
			if out.show(t) != nil {
				return 1
			}
			time.Sleep(terminalPause)
		case <-t.Done():
			if out.show(t) != nil || out.end(t) != nil {
				return 1
			}
			return 0
		}
	}
}

type terminalWriter struct {
	*json.Encoder
	shown *screen.Frame
}

// show writes what changed since the last time.
func (w *terminalWriter) show(t *screen.Terminal) error {
	f, ok := t.Frame()
	if !ok {
		return nil
	}
	s := &terminalScreen{
		Cols: f.Cols, Rows: len(f.Lines), Lines: []terminalLine{}, History: f.History, Back: f.Back, FullScreen: f.Alternate,
		Cursor: terminalCursor{f.CursorRow, f.CursorCol, f.CursorVisible},
	}
	all := w.shown == nil || w.shown.Cols != f.Cols || len(w.shown.Lines) != len(f.Lines)
	for y, l := range f.Lines {
		if all || !l.Equal(w.shown.Lines[y]) {
			s.Lines = append(s.Lines, terminalLine{y, terminalRuns(l), l.Wraps})
		}
	}
	same := !all && len(s.Lines) == 0 && f.CursorRow == w.shown.CursorRow && f.CursorCol == w.shown.CursorCol &&
		f.CursorVisible == w.shown.CursorVisible && f.History == w.shown.History && f.Back == w.shown.Back && f.Alternate == w.shown.Alternate
	w.shown = &f
	if same {
		return nil
	}
	return w.Encode(terminalRecord{Schema: listSchemaVersion, Record: "screen", terminalScreen: s})
}

func (w *terminalWriter) end(t *screen.Terminal) error {
	r := terminalRecord{Schema: listSchemaVersion, Record: "end"}
	if exit, err := t.Result(); err != nil {
		r.Message = term.UpperFirst(term.ErrText(err))
	} else {
		r.Exit = &exit
	}
	return w.Encode(r)
}

func terminalRuns(l screen.Line) []terminalRun {
	out := make([]terminalRun, len(l.Runs))
	for i, r := range l.Runs {
		has := func(a screen.Attr) bool { return r.Style.Attr&a != 0 }
		out[i] = terminalRun{
			Text: r.Text, Cols: r.Cols, FG: colorName(r.Style.FG), BG: colorName(r.Style.BG),
			Bold: has(screen.Bold), Dim: has(screen.Dim), Italic: has(screen.Italic),
			Underline: has(screen.Underline), Inverse: has(screen.Inverse), Strike: has(screen.Strike),
		}
	}
	return out
}

// colorName is "" for the color of the client, a number of the palette, or #rrggbb.
func colorName(c screen.Color) string {
	if r, g, b, ok := c.RGB(); ok {
		return fmt.Sprintf("#%02x%02x%02x", r, g, b)
	}
	if c == screen.Default {
		return ""
	}
	return fmt.Sprint(int(c))
}

// readTerminalInput does what the client asks until it closes its end.
func readTerminalInput(t *screen.Terminal, in io.Reader) error {
	lines := bufio.NewScanner(in)
	lines.Buffer(make([]byte, 0, 4<<10), maxTerminalInput)
	for lines.Scan() {
		var q terminalInput
		if json.Unmarshal(lines.Bytes(), &q) != nil {
			return errors.New("the input is not valid")
		}
		var err error
		switch {
		case q.Size != nil:
			t.Resize(q.Size.Cols, q.Size.Rows)
		case q.Scroll != 0:
			err = t.Scroll(q.Scroll)
		case q.Key != "":
			err = t.Key(screen.Key{Name: q.Key, Ctrl: q.Ctrl, Alt: q.Alt, Shift: q.Shift})
		case q.Text != "":
			err = t.Type(q.Text)
		case q.Paste != "":
			err = t.Paste(q.Paste)
		}
		if errors.Is(err, screen.ErrInputFull) {
			return err
		}
	}
	if errors.Is(lines.Err(), bufio.ErrTooLong) {
		return errors.New("the input is too long")
	}
	return nil
}

// OpenTerminal opens a shell in this boot of a VM through the guest agent, or
// logs in over SSH.
func OpenTerminal(name, instance string, ssh bool, cols, rows int) (*screen.Terminal, error) {
	return openTerminal(name, instance, ssh, nil, cols, rows)
}

func openTerminal(name, instance string, ssh bool, command []string, cols, rows int) (*screen.Terminal, error) {
	var p screen.Program
	var err error
	if ssh {
		p, err = startSSH(name, instance, cols, rows)
	} else {
		if len(command) == 0 {
			command = execShell
		}
		p, err = startShell(app.DaemonSocket, name, instance, command, cols, rows)
	}
	if err != nil {
		return nil, err
	}
	return screen.Start(p, cols, rows), nil
}

// embeddedTerminal tells scuro ssh that its terminal is a part of another
// program and ends with it, so there is no host to return to.
const embeddedTerminal = "SCURO_EMBEDDED_TERMINAL"

// screenEnv describes a screen.Screen to the programs in it.
func screenEnv() []string { return terminalEnv("xterm-256color", "truecolor") }

func withoutEnv(env []string, names ...string) []string {
	out := env[:0:0]
	for _, e := range env {
		name, _, _ := strings.Cut(e, "=")
		keep := true
		for _, n := range names {
			keep = keep && n != name
		}
		if keep {
			out = append(out, e)
		}
	}
	return out
}
