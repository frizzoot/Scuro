package policy

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxLabelRunes is the longest VM label, in Unicode code points.
const MaxLabelRunes = 128

// CheckLabel reports why s cannot be a VM label. A label is the name a
// person reads: any printable text, spaces, capitals and punctuation
// included. It is never a path, a host name or a policy name, so only text
// that could mislead a terminal or a page is refused.
func CheckLabel(s string) error {
	if !utf8.ValidString(s) {
		return errors.New("a label must be valid UTF-8 text")
	}
	if strings.TrimSpace(s) != s {
		return errors.New("a label cannot start or end with a space")
	}
	n := utf8.RuneCountInString(s)
	if n == 0 {
		return errors.New("a label cannot be empty")
	}
	if n > MaxLabelRunes {
		return fmt.Errorf("a label has at most %d characters", MaxLabelRunes)
	}
	for _, r := range s {
		switch {
		case r == '\u2028' || r == '\u2029':
			return errors.New("a label is one line")
		case r >= '\u202a' && r <= '\u202e', r >= '\u2066' && r <= '\u2069', r == '\u200e', r == '\u200f', r == '\u061c':
			return errors.New("a label cannot hold text direction controls")
		case unicode.IsControl(r):
			return errors.New("a label cannot hold control characters")
		}
	}
	return nil
}

// HostnameStem is the host name a label suggests before any suffix: lower
// case ASCII letters and digits joined by single hyphens. Apostrophes are
// dropped, so "John's Sandbox" is johns-sandbox. A label with no ASCII
// letter or digit gives "vm". A host name starts with a letter, so a stem
// that would start with a digit gets "vm-" in front, and the reserved name
// "host" becomes "vm-host".
func HostnameStem(label string) string {
	var b strings.Builder
	dash := false
	for _, r := range label {
		switch {
		case r == '\'' || r == '\u2018' || r == '\u2019' || r == '\u02bc':
			continue
		case r >= 'A' && r <= 'Z':
			r += 'a' - 'A'
			fallthrough
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = false
			b.WriteRune(r)
		default:
			dash = true
		}
	}
	s := b.String()
	switch {
	case s == "":
		return "vm"
	case s == PeerHost:
		return "vm-host"
	case s[0] >= '0' && s[0] <= '9':
		s = "vm-" + s
	}
	return trimStem(s, 63)
}

// HostnameCandidate is the n-th host name to try for a label, from 1: the
// stem, then stem-2, stem-3 and so on. The suffix is kept whole at the
// length limit: the stem is cut instead.
func HostnameCandidate(label string, n int) string {
	stem := HostnameStem(label)
	if n <= 1 {
		return stem
	}
	suffix := "-" + strconv.Itoa(n)
	return trimStem(stem, 63-len(suffix)) + suffix
}

// trimStem cuts s to at most max bytes and drops a trailing hyphen.
func trimStem(s string, max int) string {
	if len(s) > max {
		s = s[:max]
	}
	return strings.TrimRight(s, "-")
}
