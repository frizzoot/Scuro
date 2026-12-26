package term

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/textsafe"
)

const (
	AnsiOff     = "\033[0m"
	AnsiBold    = "\033[1m"
	AnsiDim     = "\033[2m"
	AnsiRed     = "\033[31m"
	AnsiGreen   = "\033[32m"
	AnsiYellow  = "\033[33m"
	AnsiCyan    = "\033[36m"
	AnsiMagenta = "\033[35m"
	// Lighter variants, for what should stand out; the standard colours above
	// and the dim attribute are the darker ones. The dashboard turns the
	// standard green, yellow, red and magenta into their lighter variants
	// (see theme in dashboard_render.go).
	AnsiBrightCyan  = "\033[96m"
	AnsiBrightBlue  = "\033[94m"
	AnsiBrightWhite = "\033[97m"
)

func UseColor(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func Paint(w io.Writer, code, s string) string {
	if !UseColor(w) {
		return s
	}
	return code + s + AnsiOff
}

// UIOK reports that an action succeeded.
func UIOK(w io.Writer, format string, a ...any) {
	fmt.Fprintf(w, "%s %s\n", Paint(w, AnsiBold+AnsiGreen, "OK:"), Sentence(Tidy(fmt.Sprintf(format, SafeArgs(a)...))))
}

// UINote prints an indented detail line under a result.
func UINote(w io.Writer, format string, a ...any) {
	fmt.Fprintf(w, "    %s\n", Paint(w, AnsiDim, Sentence(Tidy(fmt.Sprintf(format, SafeArgs(a)...)))))
}

// UIRows prints facts as rows of a label and a value, labels lined up and
// indented like the detail lines of a result: ["Key file", "/path"], ...
func UIRows(w io.Writer, rows ...[2]string) {
	n := 0
	rows = slices.Clone(rows)
	for i := range rows {
		rows[i][0] = textsafe.Line(rows[i][0])
		n = max(n, len(rows[i][0]))
	}
	for _, r := range rows {
		fmt.Fprintf(w, "    %s  %s\n", Paint(w, AnsiDim, fmt.Sprintf("%-*s", n, r[0])), textsafe.Line(r[1]))
	}
}

// SafeArgs makes the text arguments of a message safe to print: whatever an
// archive, a VM description, a guest or another user supplied cannot carry
// terminal control sequences or start a line that looks like a result. The
// format itself is Scuro's own text and is left as it is.
func SafeArgs(a []any) []any {
	out := make([]any, len(a))
	for i, v := range a {
		switch x := v.(type) {
		case string:
			v = textsafe.Line(x)
		case error:
			v = textsafe.Line(x.Error())
		case nil, bool, int, int32, int64, uint, uint16, uint32, uint64, float64:
		default:
			v = safeValue{v}
		}
		out[i] = v
	}
	return out
}

// safeValue formats any other value, such as one with a String method, and then
// makes the text safe.
type safeValue struct{ v any }

func (s safeValue) Format(f fmt.State, verb rune) {
	io.WriteString(f, textsafe.Line(fmt.Sprintf(fmt.FormatString(f, verb), s.v)))
}

// UIWarn prints a warning; the command carries on.
func UIWarn(w io.Writer, format string, a ...any) {
	fmt.Fprintf(w, "%s %s\n", Paint(w, AnsiYellow, "Warning:"), Sentence(Tidy(WithoutComponent(fmt.Sprintf(format, SafeArgs(a)...)))))
}

// WithoutComponent removes the internal component name an error may begin
// with ("helper: vault: stop the VM first" becomes "stop the VM first").
func WithoutComponent(msg string) string { return helperipc.PlainError(msg) }

// WriteRows prints `Label  Value` rows with the values lined up, the shape of
// the rows under a start result. Labels are Title Case.
func WriteRows(w io.Writer, rows [][2]string) {
	width := 0
	for _, r := range rows {
		width = max(width, len(r[0]))
	}
	for _, r := range rows {
		fmt.Fprintf(w, "%-*s  %s\n", width, r[0], textsafe.Line(r[1]))
	}
}

// UIErr prints an error and, when given, a hint on how to fix it.
func UIErr(w io.Writer, msg string, hints ...string) {
	msg = textsafe.Text(WithoutComponent(msg))
	fmt.Fprintf(w, "%s %s\n", Paint(w, AnsiRed, "Error:"), Sentence(Tidy(msg)))
	for _, h := range hints {
		if h == "" {
			continue
		}
		fmt.Fprintf(w, "    %s %s\n", Paint(w, AnsiDim, "Hint:"), Sentence(Tidy(textsafe.Text(h))))
	}
}

// lowercaseWords are commands, tools and file names that stay lower case at the
// start of a message.
var lowercaseWords = map[string]bool{
	"scuro": true, "ssh": true, "sudo": true, "systemctl": true, "journalctl": true,
	"nft": true, "qemu": true, "swtpm": true, "mkosi": true, "apt": true, "dnf": true,
	"pacman": true, "go": true, "make": true, "sh": true, "vsock": true, "kvm": true,
	"nftables": true, "cgroup": true, "dm-verity": true, "systemd": true,
}

// Sentence upper-cases the first letter of a message, unless it starts with a
// command, a path, an option or an identifier (anything that is not a plain
// word), which would read wrongly with a capital.
func Sentence(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 || !unicode.IsLower(r) {
		return s
	}
	word := s
	if i := strings.IndexAny(s, " \t\n"); i >= 0 {
		word = s[:i]
	}
	word = strings.TrimSuffix(word, ":")
	for _, c := range word {
		if !unicode.IsLetter(c) {
			return s
		}
	}
	if lowercaseWords[word] {
		return s
	}
	return string(unicode.ToUpper(r)) + s[n:]
}

// Tidy drops one closing full stop, so messages end the same way whether or not
// the author wrote one. A message ending in "..." or a file extension-like
// ".x" is left alone.
func Tidy(s string) string {
	s = strings.TrimRight(s, " ")
	if strings.HasSuffix(s, ".") && !strings.HasSuffix(s, "..") {
		return s[:len(s)-1]
	}
	return s
}

// ErrText is an error's message for the user. Raw file errors ("lstat /x: no
// such file or directory") become "Cannot access /x: not found".
func ErrText(err error) string {
	if errors.Is(err, daemon.ErrCLIUserDenied) {
		return "This user may not use Scuro. An administrator can allow it: sudo scuro user add " + CurrentUserName()
	}
	var pe *fs.PathError
	if !errors.As(err, &pe) || err.Error() != pe.Error() {
		return err.Error()
	}
	reason := pe.Err.Error()
	switch {
	case errors.Is(pe.Err, fs.ErrNotExist):
		reason = "not found"
	case errors.Is(pe.Err, fs.ErrPermission):
		reason = "permission denied"
	}
	verb := "access"
	switch strings.ToLower(pe.Op) {
	case "open", "read", "readfile":
		verb = "read"
	case "write", "writefile":
		verb = "write"
	case "mkdir", "mkdirall":
		verb = "create"
	}
	return fmt.Sprintf("cannot %s %s: %s", verb, textsafe.Line(pe.Path), reason)
}
