package cli

import (
	"errors"
	"io"
	"net"
	"os"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"scuro/internal/proto"
	"scuro/internal/term"
)

// execShell is the command of scuro exec -tty VM: bash if the VM has it.
var execShell = []string{"/bin/sh", "-c", "command -v bash >/dev/null && exec bash; exec sh"}

// guestTerms are the terminal types that a small Debian image knows.
var guestTerms = regexp.MustCompile(`^(xterm|screen|tmux|rxvt-unicode)(-256color)?$|^(rxvt|linux|dumb|vt100|vt220)$`)

// terminalEnv tells a command in the VM what its terminal can do. Another type
// than guestTerms is unknown to most images, and all of them understand xterm.
func terminalEnv(termName, colorTerm string) []string {
	if !guestTerms.MatchString(termName) {
		termName = "xterm-256color"
	}
	env := []string{"TERM=" + termName}
	if colorTerm == "truecolor" || colorTerm == "24bit" {
		env = append(env, "COLORTERM="+colorTerm)
	}
	return env
}

// terminalFiles are the terminal that scuro exec runs in, or false without one.
func terminalFiles(stdin io.Reader, stdout io.Writer) (in, out *os.File, ok bool) {
	in, _ = stdin.(*os.File)
	out, _ = stdout.(*os.File)
	return in, out, in != nil && out != nil && term.IsTerminal(in) && term.IsTerminal(out)
}

// terminalSize is the size of the terminal f for a request.
func terminalSize(f *os.File) proto.ExecSize {
	w, h := term.TermSize(int(f.Fd()))
	return proto.ExecSize{Cols: uint16(min(w, proto.MaxExecSize)), Rows: uint16(min(h, proto.MaxExecSize))}
}

// errLeftTerminal: the user ended the session with the keys for it.
var errLeftTerminal = errors.New("left the session")

// errInputStuck: the VM took nothing of a large input for too long.
var errInputStuck = errors.New("the VM did not take the input, so Scuro ended the session. Its programs are stopped")

// runTerminalSession is runExecSession for a command that has a terminal. It
// joins the keys and the screen of in and out to the command until it ends. The
// output passes the filter of scuro console, and afterwards the terminal is as
// it was before.
func runTerminalSession(conn net.Conn, in, out *os.File, timeout time.Duration) (code int32, timedOut bool, err error) {
	resize, quit, unwatch := term.WatchSignals()
	defer unwatch()
	restore, err := term.MakeTransparent(int(in.Fd()))
	if err != nil {
		return 0, false, err
	}
	screen := newConsoleFilter(out)
	typed := newTypedInput()
	stop, keysEnd := make(chan struct{}), make(chan struct{})
	var left, signaled, stuck atomic.Bool
	defer func() {
		close(stop)
		conn.Close()
		<-keysEnd // it must not read a key for the next program
		if stuck.Load() {
			discardInput(in)
		}
		restoreTerminal(screen)
		restore()
	}()

	var mu sync.Mutex
	frames := proto.ExecFrameWriter{W: conn}
	send := func(ch byte, data []byte) error {
		mu.Lock()
		defer mu.Unlock()
		return frames.WriteFrame(ch, data)
	}
	go func() {
		// The window can have changed since the request.
		send(proto.ExecResize, terminalSize(out).Payload())
		for {
			select {
			case <-stop:
				return
			case <-resize:
				send(proto.ExecResize, terminalSize(out).Payload())
			}
		}
	}()
	// A program that does not read its input can hold up what is sent to it. The
	// keys to leave and a signal still have to work, so neither waits for that.
	go typed.send(stop, proto.MaxExecChunk, func(b []byte) error { return send(proto.ExecStdin, b) })
	go func() {
		select {
		case <-stop:
		case <-quit:
			signaled.Store(true)
			conn.Close()
		}
	}()
	go func() {
		defer close(keysEnd)
		keys := consoleKeys{tildeOnly: true}
		tty := termReader{in, stop}
		buf := make([]byte, 4<<10)
		for {
			n, err := tty.Read(buf)
			b, leave := keys.feed(buf[:n])
			left.Store(leave)
			stuck.Store(!leave && !typed.add(b, stop))
			if left.Load() || stuck.Load() || err != nil && err != io.EOF {
				conn.Close()
				return
			}
			if err != nil {
				return
			}
		}
	}()
	code, timedOut, err = readExecSession(conn, screen, screen, timeout)
	switch {
	case left.Load():
		err = errLeftTerminal
	case signaled.Load():
		err = errors.New("the session was interrupted. Its programs are stopped")
	case stuck.Load():
		err = errInputStuck
	}
	return code, timedOut, err
}
