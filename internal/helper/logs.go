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

// maxLogRead is how much of the end of a console log is read at most.
const maxLogRead = 64 << 10

// consoleTail returns the last lines of a VM's console log, running or not.
// The log is written by the guest, so it is untrusted: control characters
// (terminal escape sequences included) are replaced before it is returned.
func (s *Server) consoleTail(name string, lines int) (string, error) {
	if !policy.ValidName(name) {
		return "", fmt.Errorf("helper: bad VM name %q", name)
	}
	if lines == 0 {
		lines = 40
	}
	if lines < 1 || lines > helperipc.MaxLogLines {
		return "", fmt.Errorf("helper: lines must be 1-%d", helperipc.MaxLogLines)
	}
	f, err := os.OpenFile(filepath.Join(s.cfg.LogDir, name+consoleExt), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("helper: no console log for %q", name)
		}
		return "", fmt.Errorf("helper: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("helper: console log for %q is not a regular file", name)
	}
	off := st.Size() - maxLogRead
	if off < 0 {
		off = 0
	}
	buf := make([]byte, st.Size()-off)
	n, err := f.ReadAt(buf, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	buf = buf[:n]
	if text := bytes.TrimLeft(buf, "\x00"); len(text) < len(buf) {
		buf = text // it starts behind the hole that limitLog left
	} else if off > 0 {
		// Drop the partial first line.
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			buf = buf[i+1:]
		}
	}
	return lastLines(sanitize(buf), lines), nil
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

func lastLines(s string, n int) string {
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return ""
	}
	parts := strings.Split(s, "\n")
	if len(parts) > n {
		parts = parts[len(parts)-n:]
	}
	return strings.Join(parts, "\n") + "\n"
}
