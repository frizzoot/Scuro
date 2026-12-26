package term

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"scuro/internal/textsafe"
)

// Clean makes untrusted text (VM names, console output) safe to print: no
// escape sequences or other control characters can reach the terminal.
func Clean(s string) string { return textsafe.Text(s) }

func CleanList(names []string) string {
	c := make([]string, len(names))
	for i, n := range names {
		c[i] = Clean(n)
	}
	return strings.Join(c, ", ")
}

// UpperFirst capitalizes the first letter of s.
func UpperFirst(s string) string {
	if s == "" {
		return s
	}
	r, n := utf8.DecodeRuneInString(s)
	return string(unicode.ToUpper(r)) + s[n:]
}

func Plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// LowerFirst lower-cases the first letter, for an instruction inside a sentence.
func LowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// Quote shows a label or an operand in a message: in quotes when it has a
// space or is empty, cleaned of terminal control text either way.
func Quote(s string) string {
	s = Clean(s)
	if s == "" || strings.ContainsAny(s, " \t\"") {
		return fmt.Sprintf("%q", s)
	}
	return s
}

// ShellWord is s as one shell word, quoted only when it needs to be. A
// leading ~/ stays outside the quotes, so the shell still expands it.
func ShellWord(s string) string {
	if rest, ok := strings.CutPrefix(s, "~/"); ok && rest != "" {
		return "~/" + ShellWord(rest)
	}
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./+=:@,") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func HumanBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func SizeMiB(m int) string {
	switch {
	case m >= 1<<20 && m%(1<<20) == 0:
		return fmt.Sprintf("%d TiB", m>>20)
	case m >= 1024 && m%1024 == 0:
		return fmt.Sprintf("%d GiB", m>>10)
	}
	return fmt.Sprintf("%d MiB", m)
}

// ShortDuration is a wait in seconds, or minutes and seconds.
func ShortDuration(d time.Duration) string {
	s := int(d / time.Second)
	if s < 60 {
		return fmt.Sprintf("%ds", s)
	}
	return fmt.Sprintf("%dm%02ds", s/60, s%60)
}

func CurrentUserName() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return strconv.Itoa(os.Getuid())
}
