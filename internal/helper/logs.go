package helper

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

// The names of a VM's logs in the log directory end in these.
const (
	consoleExt = ".console"
	qemuLogExt = ".qemu.log"
)

const (
	// maxLogRead is how much of the end of a console log is read at most.
	maxLogRead = 64 << 10
	// maxLogNext is how much a reader that follows a log gets at a time. JSON
	// writes a character with six at most, so it always fits into a reply.
	maxLogNext = 32 << 10
	// maxLogReply is how long the text of a reply may be in JSON.
	maxLogReply = helperipc.MaxFrame - 4<<10
)

// consoleBoot is the boot of a VM that wrote a console log.
type consoleBoot struct {
	instance string
	owner    int
}

// consoleBoot returns the boot that wrote the console log of name, and
// whether it still runs.
func (s *Server) consoleBoot(name string) (boot consoleBoot, live bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	boot = s.consoles[name]
	r := s.vms[name]
	return boot, r != nil && r.info.Instance == boot.instance
}

// consoleTail returns the last lines of a VM's console log, running or not.
// The log is written by the guest, so it is untrusted: control characters
// (terminal escape sequences included) are replaced before it is returned.
func (s *Server) consoleTail(name string, lines int) (string, error) {
	f, size, err := s.openConsole(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	buf, _, err := readTail(f, size)
	if err != nil {
		return "", err
	}
	text := strings.TrimSuffix(lastLines(sanitize(buf), lines), "\n")
	if text == "" {
		return "", nil
	}
	return text + "\n", nil
}

// consoleFollow returns the part of a console log that a reader does not have
// yet, and where to go on. A reader starts without a position and gets the
// last lines. After that the position names the boot, so the reader never gets
// the text of another boot, and only the owner of that boot gets its text.
func (s *Server) consoleFollow(name string, owner, lines int, at helperipc.LogPosition) (string, *helperipc.LogFollow, error) {
	first := at.Instance == ""
	// First whether the boot runs, then its text: what a boot that has ended
	// wrote is all there.
	boot, live := s.consoleBoot(name)
	if !first && boot.instance != at.Instance {
		return "", &helperipc.LogFollow{LogPosition: at, Ended: true}, nil
	}
	if !first && owner != 0 && owner != boot.owner {
		return "", nil, fmt.Errorf("helper: %s belongs to another user", name)
	}
	f, size, err := s.openConsole(name)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	next := &helperipc.LogFollow{LogPosition: helperipc.LogPosition{Instance: boot.instance}}
	var buf []byte
	if first {
		buf, next.Offset, err = readTail(f, size)
	} else {
		buf, next.Offset, next.Lost, err = readNext(f, at.Offset)
		next.More = at.Offset < next.Offset && next.Offset < size
	}
	if err != nil {
		return "", nil, err
	}
	// A start makes a new empty log, names its boot and only then runs the VM.
	// So this is the text of the boot above if that boot is still named.
	if now, _ := s.consoleBoot(name); now != boot {
		if first {
			return "", nil, fmt.Errorf("helper: %s has just started again. Try again", name)
		}
		return "", &helperipc.LogFollow{LogPosition: at, Ended: true}, nil
	}
	next.Ended = !live && !next.More
	if !next.Ended {
		// The rest of a character that is cut here comes with the next text.
		cut := cutRune(buf)
		buf, next.Offset = buf[:len(buf)-cut], next.Offset-int64(cut)
	}
	text := sanitize(buf)
	if first {
		text = lastLines(text, lines)
	}
	return text, next, nil
}

// openConsole opens the console log of name for reading.
func (s *Server) openConsole(name string) (f *os.File, size int64, err error) {
	if !policy.ValidName(name) {
		return nil, 0, fmt.Errorf("helper: bad VM name %q", name)
	}
	f, err = os.OpenFile(filepath.Join(s.cfg.LogDir, name+consoleExt), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, fmt.Errorf("helper: no console log for %q", name)
	}
	if err != nil {
		return nil, 0, fmt.Errorf("helper: %w", err)
	}
	st, err := f.Stat()
	if err == nil && !st.Mode().IsRegular() {
		err = fmt.Errorf("helper: console log for %q is not a regular file", name)
	}
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, st.Size(), nil
}

// readTail reads the last maxLogRead of a log without the part of a line that
// it starts with. end is the position behind the text.
func readTail(f *os.File, size int64) (buf []byte, end int64, err error) {
	off := max(0, size-maxLogRead)
	buf = make([]byte, size-off)
	n, err := f.ReadAt(buf, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, 0, err
	}
	buf, end = buf[:n], off+int64(n)
	if text := bytes.TrimLeft(buf, "\x00"); len(text) < len(buf) {
		return text, end, nil // it starts behind the hole that limitLog left
	}
	if off > 0 {
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			buf = buf[i+1:]
		}
	}
	return buf, end, nil
}

const seekData = 3 // SEEK_DATA

// readNext reads the text of a log from off on, maxLogNext at most. end is the
// position behind it. lost says that limitLog gave up text at off.
func readNext(f *os.File, off int64) (buf []byte, end int64, lost bool, err error) {
	start, err := f.Seek(off, seekData)
	if errors.Is(err, syscall.ENXIO) {
		return nil, off, false, nil // nothing was written there yet
	}
	if err != nil {
		return nil, 0, false, err
	}
	buf = make([]byte, maxLogNext)
	n, err := f.ReadAt(buf, start)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, 0, false, err
	}
	buf, end = buf[:n], start+int64(n)
	// A hole ends at a block of the file system, and zeros fill the block up
	// to the text.
	if begin, err := f.Seek(0, seekData); err == nil && begin > 0 {
		text := bytes.TrimLeft(buf, "\x00")
		lost = start > off || len(text) < len(buf)
		buf = text
	}
	return buf, end, lost, nil
}

// cutRune returns how many bytes at the end of b are the start of a character
// whose rest is missing.
func cutRune(b []byte) int {
	for i := 1; i < utf8.UTFMax && i <= len(b); i++ {
		if tail := b[len(b)-i:]; utf8.RuneStart(tail[0]) {
			if utf8.FullRune(tail) {
				return 0
			}
			return i
		}
	}
	return 0
}

// sanitize keeps printable text, newlines and tabs, and replaces everything
// else (ESC, other C0/C1 controls, invalid UTF-8) with '?'. Carriage
// returns from the serial console are dropped.
func sanitize(b []byte) string {
	var out strings.Builder
	out.Grow(len(b))
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		b = b[size:]
		switch {
		case r == '\n' || r == '\t':
			out.WriteRune(r)
		case r == '\r':
		case r == utf8.RuneError && size <= 1:
			out.WriteByte('?')
		case unicode.IsControl(r) || r == 0x2028 || r == 0x2029 || unicode.In(r, unicode.Bidi_Control):
			out.WriteByte('?')
		default:
			out.WriteRune(r)
		}
	}
	return out.String()
}

// lastLines returns the last n lines of s, as many as a reply can hold. A last
// line without an end counts too and stays without one.
func lastLines(s string, n int) string {
	// JSON writes these characters longer, so a log can outgrow a reply.
	room := maxLogReply
	for i := len(s) - 1; i >= 0; i-- {
		switch s[i] {
		case '<', '>', '&':
			room -= 6
		case '"', '\\', '\n', '\t':
			room -= 2
		default:
			room--
		}
		if room < 0 {
			_, s, _ = strings.Cut(s[i+1:], "\n")
			break
		}
	}
	at := len(strings.TrimSuffix(s, "\n"))
	for ; n > 0; n-- {
		if at = strings.LastIndexByte(s[:at], '\n'); at < 0 {
			return s
		}
	}
	return s[at+1:]
}
