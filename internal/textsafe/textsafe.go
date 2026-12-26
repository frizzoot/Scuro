// Package textsafe makes text that Scuro did not write safe to print on a
// terminal. Names, tags, command lines and descriptions come from archives,
// VM descriptions, guests and other users. They must not be able to move the
// cursor, change the title, write to the clipboard, answer a terminal query,
// start a new line that looks like a result, or reorder the text around them.
package textsafe

import (
	"bytes"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Line returns s on one line: every control character, including a line
// break, an escape and the C1 controls, becomes "?", a tab becomes a space,
// and so does any other character that changes how text is ordered or hidden
// (bidirectional controls, zero-width and invisible formatting characters).
func Line(s string) string { return clean(s, false) }

// Text is Line for text that may have several lines: line breaks stay.
func Text(s string) string { return clean(s, true) }

// Strip removes what Text replaces, and every other character that shows
// nothing: variation selectors, fillers and tags. Line breaks and tabs stay. It
// is for text that a program reads as data, such as an AI client, where a
// hidden character can carry words that no person sees.
func Strip(s string) string {
	if !needsCleaning(s) {
		return s
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t' || r == unicode.ReplacementChar:
			return r
		case unicode.IsControl(r), r == 0x2028, r == 0x2029,
			unicode.In(r, unicode.Cf, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point):
			return -1
		}
		return r
	}, s)
}

func clean(s string, keepNewline bool) string {
	if !needsCleaning(s) {
		return s
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' && keepNewline:
			return r
		case r == '\t':
			return ' '
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			return '?'
		case r == unicode.ReplacementChar:
			return r
		case unicode.Is(unicode.Cf, r), r == 0x2028, r == 0x2029:
			return '?'
		}
		return r
	}, s)
}

func needsCleaning(s string) bool {
	for _, r := range s {
		if r < 0x20 || r >= 0x7f {
			return true
		}
	}
	return false
}

// Writer passes a stream of another program's output through Text: line
// breaks stay, and everything else that Text replaces is replaced. It holds
// back an unfinished line until its end arrives, the line grows past
// maxPending bytes, or Flush.
type Writer struct {
	w       io.Writer
	pending []byte
}

const maxPending = 4096

// NewWriter returns a Writer that writes cleaned text to w.
func NewWriter(w io.Writer) *Writer { return &Writer{w: w} }

// Write cleans every complete line in p. It reports len(p) once the lines
// are written, so a command's output copy does not stop early.
func (cw *Writer) Write(p []byte) (int, error) {
	cw.pending = append(cw.pending, p...)
	end := bytes.LastIndexByte(cw.pending, '\n') + 1
	if end == 0 && len(cw.pending) > maxPending {
		// A long line without a break: write all but an unfinished last
		// character.
		end = len(cw.pending)
		if i := lastRuneStart(cw.pending); !utf8.FullRune(cw.pending[i:]) {
			end = i
		}
	}
	if end == 0 {
		return len(p), nil
	}
	if _, err := io.WriteString(cw.w, Text(string(cw.pending[:end]))); err != nil {
		return 0, err
	}
	cw.pending = append(cw.pending[:0], cw.pending[end:]...)
	return len(p), nil
}

// Flush writes the unfinished line, cleaned.
func (cw *Writer) Flush() error {
	if len(cw.pending) == 0 {
		return nil
	}
	_, err := io.WriteString(cw.w, Text(string(cw.pending)))
	cw.pending = cw.pending[:0]
	return err
}

func lastRuneStart(b []byte) int {
	i := len(b) - 1
	for i > 0 && !utf8.RuneStart(b[i]) {
		i--
	}
	return max(i, 0)
}
