package term

import (
	"os"
	"os/signal"
	"syscall"
	"unsafe"
)

func Ioctl(fd int, req uintptr, arg unsafe.Pointer) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(arg)); e != 0 {
		return e
	}
	return nil
}

// IsTerminal reports whether f is a terminal. /dev/null, for example, is not.
func IsTerminal(f *os.File) bool {
	var t syscall.Termios
	return Ioctl(int(f.Fd()), syscall.TCGETS, unsafe.Pointer(&t)) == nil
}

// MakeRaw puts the terminal on fd into raw input mode: keys arrive one byte at
// a time with no echo, no line editing, and no signal characters (Ctrl-C is
// the byte 0x03). restore puts it back as it was.
func MakeRaw(fd int) (restore func(), err error) { return makeRaw(fd, true) }

// MakeTransparent is MakeRaw for a terminal that shows the output of another
// terminal. That one has changed the line ends already, so this one must not
// change them again: a full-screen program uses a line feed to go straight down.
func MakeTransparent(fd int) (restore func(), err error) { return makeRaw(fd, false) }

func makeRaw(fd int, lineEnds bool) (restore func(), err error) {
	var old syscall.Termios
	if err := Ioctl(fd, syscall.TCGETS, unsafe.Pointer(&old)); err != nil {
		return nil, err
	}
	t := old
	t.Iflag &^= syscall.IGNBRK | syscall.BRKINT | syscall.PARMRK | syscall.ISTRIP | syscall.INLCR | syscall.IGNCR | syscall.ICRNL | syscall.IXON
	t.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	t.Cflag &^= syscall.CSIZE | syscall.PARENB
	t.Cflag |= syscall.CS8
	if !lineEnds {
		t.Oflag &^= syscall.OPOST
	}
	// Reads give up after a tenth of a second with nothing, so the reader can
	// notice the dashboard has ended and stop, instead of staying blocked and
	// swallowing the first key typed at the shell afterwards.
	t.Cc[syscall.VMIN] = 0
	t.Cc[syscall.VTIME] = 1
	if err := Ioctl(fd, syscall.TCSETS, unsafe.Pointer(&t)); err != nil {
		return nil, err
	}
	return func() { _ = Ioctl(fd, syscall.TCSETS, unsafe.Pointer(&old)) }, nil
}

// ReadInput reads keys from the terminal. It returns 0, nil when the read timed
// out with nothing typed (see makeRaw).
func ReadInput(f *os.File, buf []byte) (int, error) {
	n, err := syscall.Read(int(f.Fd()), buf)
	if err == syscall.EINTR || err == syscall.EAGAIN {
		return 0, nil
	}
	if n < 0 {
		n = 0
	}
	return n, err
}

// DropInput discards what was typed on the terminal and not read yet.
func DropInput(fd int) {
	const tcflsh, tciflush = 0x540b, 0 // not in package syscall
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), tcflsh, tciflush)
}

// TermSize returns the terminal's columns and rows, or 80x24 if unknown.
func TermSize(fd int) (w, h int) {
	var ws struct{ Row, Col, X, Y uint16 }
	if err := Ioctl(fd, syscall.TIOCGWINSZ, unsafe.Pointer(&ws)); err != nil || ws.Col == 0 || ws.Row == 0 {
		return 80, 24
	}
	return int(ws.Col), int(ws.Row)
}

// WatchSignals sends on resize when the window changes size and on quit when
// the session is asked to end (Ctrl-C is a plain key in raw mode; this covers
// kill and a dropped SSH connection), so the terminal is always put back. stop
// ends the watch: the signals then do again what they did before.
func WatchSignals() (resize, quit <-chan os.Signal, stop func()) {
	r := make(chan os.Signal, 1)
	q := make(chan os.Signal, 1)
	signal.Notify(r, syscall.SIGWINCH)
	signal.Notify(q, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT)
	return r, q, func() { signal.Stop(r); signal.Stop(q) }
}
