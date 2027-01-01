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
	stop, typedEnd := make(chan struct{}), make(chan struct{})
	defer func() {
		close(stop)
		conn.Close()
		<-typedEnd // it must not read a key for the next program
		screen.restore()
		restore()
	}()

	var mu sync.Mutex
	frames := proto.ExecFrameWriter{W: conn}
	send := func(ch byte, data []byte) error {
		mu.Lock()
		defer mu.Unlock()
		return frames.WriteFrame(ch, data)
	}
	var left, signaled atomic.Bool
	go func() {
		// The window can have changed since the request.
		send(proto.ExecResize, terminalSize(out).Payload())
		for {
			select {
			case <-stop:
				return
			case <-resize:
				send(proto.ExecResize, terminalSize(out).Payload())
			case <-quit:
				signaled.Store(true)
				conn.Close()
				return
			}
		}
	}()
	go func() {
		defer close(typedEnd)
		keys := consoleKeys{tildeOnly: true}
		typed := termReader{in, stop}
		buf := make([]byte, proto.MaxExecChunk/2)
		for {
			n, err := typed.Read(buf)
			b, leave := keys.feed(buf[:n])
			if len(b) > 0 && send(proto.ExecStdin, b) != nil {
				return
			}
			if leave || err != nil && err != io.EOF {
				left.Store(leave)
				conn.Close()
			}
			if leave || err != nil {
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
	}
	return code, timedOut, err
}
