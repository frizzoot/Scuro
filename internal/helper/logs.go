package helper

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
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
	// The uid that owned the VM which wrote them.
	logOwnerExt = ".owner"

	defaultLogLines = 40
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
	text, err := s.logTail(name, consoleExt, lines)
	if text != "" || err != nil {
		return text, err
	}
	// Nothing ran in the VM. If QEMU could not start it, QEMU said why.
	text, err = s.logTail(name, qemuLogExt, lines)
	if err != nil {
		return "", nil
	}
	return text, nil
}

// logTail returns the last lines of one of the logs of name.
func (s *Server) logTail(name, ext string, lines int) (string, error) {
	f, size, err := s.openLog(name, ext)
	if err != nil {
		return "", err
	}
	defer f.Close()
	buf, _, cut, err := readTail(f, size)
	if err != nil {
		return "", err
	}
	text := strings.TrimSuffix(lastLines(sanitize(buf), lines, cut), "\n")
	if text == "" {
		return "", nil
	}
	return text + "\n", nil
}

// consoleFollow returns the part of a console log that a reader does not have
// yet, and where to go on. A reader starts with a number of lines and gets the
// last ones, of the boot that the position names or else of the newest one.
// After that it has no lines and a position that names the boot, so the reader
// never gets the text of another boot, and only the owner of that boot gets its
// text.
func (s *Server) consoleFollow(name string, owner, lines int, at helperipc.LogPosition) (string, *helperipc.LogFollow, error) {
	first, named := at.Instance == "" || lines > 0, at.Instance != ""
	// First whether the boot runs, then its text: what a boot that has ended
	// wrote is all there.
	boot, live := s.consoleBoot(name)
	if named && boot.instance != at.Instance {
		if first {
			return "", nil, fmt.Errorf("helper: %s has restarted or was replaced since instance %s", name, at.Instance)
		}
		return "", &helperipc.LogFollow{LogPosition: at, Ended: true}, nil
	}
	if named && owner != 0 && owner != boot.owner {
		return "", nil, fmt.Errorf("helper: %s belongs to another user", name)
	}
	f, size, err := s.openLog(name, consoleExt)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	next := &helperipc.LogFollow{LogPosition: helperipc.LogPosition{Instance: boot.instance}}
	var buf []byte
	cutStart := false
	if first {
		buf, next.Offset, cutStart, err = readTail(f, size)
	} else {
		buf, next.Offset, next.Lost, err = readNext(f, at.Offset)
		next.More = at.Offset < next.Offset && next.Offset < size
	}
	if err != nil {
		return "", nil, err
	}
	// Nothing ran in the VM. If QEMU could not start it, QEMU said why.
	why := ""
	if !live && next.Offset == 0 {
		if why, err = s.logTail(name, qemuLogExt, cmp.Or(lines, defaultLogLines)); err != nil {
			why = ""
		}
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
		text = lastLines(text, lines, cutStart)
	}
	if text == "" {
		text = why
	}
	return text, next, nil
}

// recordLogOwner says who may read the next logs of name. They outlive the VM,
// and another user can create one with the same name.
func (s *Server) recordLogOwner(name string, owner int) error {
	path := filepath.Join(s.cfg.LogDir, name+logOwnerExt)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("helper: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("helper: %w", err)
	}
	_, err = f.WriteString(strconv.Itoa(owner))
	if err := errors.Join(err, f.Close()); err != nil {
		return fmt.Errorf("helper: recording the owner of the log: %w", err)
	}
	return nil
}

// mayReadLogs refuses the logs of a VM of another user. owner 0 may read every
// log. The logs of v0.1.0-alpha.1 have no record. recorded refuses those too:
// nothing else says whose they are.
func (s *Server) mayReadLogs(name string, owner int, recorded bool) error {
	if !policy.ValidName(name) {
		return fmt.Errorf("helper: bad VM name %q", name)
	}
	if owner == 0 {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(s.cfg.LogDir, name+logOwnerExt))
	missing := errors.Is(err, os.ErrNotExist)
	if missing && !recorded {
		return nil
	}
	if err != nil && !missing {
		return fmt.Errorf("helper: %w", err)
	}
	if string(b) != strconv.Itoa(owner) {
		return fmt.Errorf("helper: no console log for %q", name)
	}
	return nil
}

// openLog opens the console log or the QEMU log of name for reading.
func (s *Server) openLog(name, ext string) (f *os.File, size int64, err error) {
	if !policy.ValidName(name) {
		return nil, 0, fmt.Errorf("helper: bad VM name %q", name)
	}
	f, err = os.OpenFile(filepath.Join(s.cfg.LogDir, name+ext), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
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

// readTail reads the last maxLogRead of a log. end is the position behind the
// text, and cut says that the text can start in the middle of a line.
func readTail(f *os.File, size int64) (buf []byte, end int64, cut bool, err error) {
	off := max(0, size-maxLogRead)
	buf = make([]byte, size-off)
	n, err := f.ReadAt(buf, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, 0, false, err
	}
	buf, end = buf[:n], off+int64(n)
	if gapAt(f, off, buf) {
		return bytes.TrimLeft(buf, "\x00"), end, false, nil // all that is left
	}
	if off == 0 {
		return buf, end, false, nil
	}
	for i := 0; i < utf8.UTFMax && len(buf) > 0 && !utf8.RuneStart(buf[0]); i++ {
		buf = buf[1:]
	}
	return buf, end, true, nil
}

const seekData = 3 // SEEK_DATA

// readNext reads the text of a log from off on, maxLogNext at most. end is the
// position behind it. lost says that limitLog gave up text at off.
//
// QEMU opens the file once and writes at a position of its own, which only
// grows. So the text goes on behind off also after limitLog has emptied the
// file, and a file that is shorter than off has no new text yet.
func readNext(f *os.File, off int64) (buf []byte, end int64, lost bool, err error) {
	start, err := f.Seek(off, seekData)
	if errors.Is(err, syscall.ENXIO) {
		return nil, off, false, nil // nothing was written there yet
	}
	if errors.Is(err, syscall.EINVAL) {
		start, err = off, nil // this file system cannot tell where a hole is
	}
	if err != nil {
		return nil, 0, false, err
	}
	lost = start > off
	for {
		buf = make([]byte, maxLogNext)
		n, err := f.ReadAt(buf, start)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, 0, false, err
		}
		buf, start = buf[:n], start+int64(n)
		lost = lost || gapAt(f, start-int64(n), buf)
		if lost {
			buf = bytes.TrimLeft(buf, "\x00")
		}
		if len(buf) > 0 || n < maxLogNext {
			return buf, start, lost, nil
		}
	}
}

// A block of a file system has this size or more. So many zeros in a row are
// not from a guest.
const minBlock = 4 << 10

// gapAt reports whether text, which is at off in the log, starts with the
// zeros that limitLog left. The hole ends at a block of the file system, and
// zeros fill that block up to the text. A single zero behind the first text is
// what the guest wrote.
func gapAt(f *os.File, off int64, text []byte) bool {
	if len(text) == 0 || text[0] != 0 {
		return false
	}
	if n := len(text) - len(bytes.TrimLeft(text, "\x00")); n >= minBlock {
		return true
	}
	begin, err := f.Seek(0, seekData)
	if err != nil || begin == 0 {
		return false
	}
	b := make([]byte, minBlock)
	for begin < off {
		n, _ := f.ReadAt(b[:min(minBlock, off-begin)], begin)
		if n == 0 || len(bytes.TrimLeft(b[:n], "\x00")) > 0 {
			return false
		}
		begin += int64(n)
	}
	return true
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
// line without an end counts too and stays without one. cut says that s can
// start in the middle of a line. A part of a line is left out, but if there is
// nothing else, it stays and starts with "…".
func lastLines(s string, n int, cut bool) string {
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
			s, cut = s[i+1:], s[i] != '\n'
			break
		}
	}
	if cut && s != "" {
		if i := strings.IndexByte(s, '\n'); i >= 0 && i < len(s)-1 {
			s = s[i+1:]
		} else {
			for s != "" && !utf8.RuneStart(s[0]) {
				s = s[1:]
			}
			s = "…" + s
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
