package cli

import (
	"flag"
	"fmt"
	"io"
	"regexp"
	"strings"

	"scuro/internal/term"
)

// overview is `scuro help` and usage is `scuro help -all`, both made from
// the command table.
var (
	overview = overviewText(false)
	usage    = overviewText(true)
)

// helpCmd answers `scuro help [COMMAND [ACTION] | guide [NAME] | -all]`. A
// word that is not a command but is a guide shows the guide.
func helpCmd(args []string, stdout, stderr io.Writer) int {
	switch {
	case len(args) == 0:
		fmt.Fprint(stdout, overview)
		return 0
	case len(args) == 1 && (args[0] == "-all" || args[0] == "--all"):
		fmt.Fprint(stdout, usage)
		return 0
	case len(args) == 1 && args[0] == "guide":
		listGuides(stdout)
		return 0
	}
	if c, ok := completionCmds[strings.Join(args, " ")]; ok {
		return writeHelp(c, stdout)
	}
	name := strings.Join(args, " ")
	if len(args) == 2 && args[0] == "guide" {
		name = args[1]
	}
	if p, ok := guideNamed(name); ok && (len(args) == 1 || args[0] == "guide") {
		return showGuideFile(p, stdout, stderr)
	}
	if args[0] == "guide" {
		hint := "List the guides: scuro help guide"
		if near := nearest(args[len(args)-1], guideNames(), nil); near != "" {
			hint = "Closest guide: scuro help guide " + near
		}
		term.UIErr(stderr, fmt.Sprintf("No guide called %q", strings.Join(args[1:], " ")), hint)
		return 2
	}
	hint := "List the commands: scuro help"
	if near := nearest(args[0], append(topCommands(), guideNames()...), commandAliases); near != "" && len(args) == 1 {
		hint = "Closest match: scuro help " + near
	}
	term.UIErr(stderr, fmt.Sprintf("No command or guide called %q", name), hint)
	return 2
}

// guideNames are the names `scuro help guide` takes.
func guideNames() []string {
	var out []string
	for _, p := range guideIndex.Guides() {
		out = append(out, p.Name)
	}
	return out
}

// flagUsage prints a command's usage lines, its notes and its flags, aligned,
// with each description starting with a capital letter.
func flagUsage(fs *flag.FlagSet, w io.Writer) func() {
	return func() {
		fmt.Fprint(w, SynopsisOf(fs.Name())+notesOf(fs.Name()))
		WriteFlags(w, fs)
	}
}

// SynopsisOf is the "Usage:" block of a command path, from the command
// table.
func SynopsisOf(path string) string {
	lines := usageLines(completionCmds[path])
	if len(lines) == 0 {
		lines = []string{"scuro " + path + " [flags]"}
	}
	return fitWidth("Usage: " + strings.Join(lines, "\n       ") + "\n")
}

// parseAnywhere parses fs from args where flags may come before, between or
// after the operands, and returns the operands. Everything after "--" is an
// operand.
func parseAnywhere(fs *flag.FlagSet, args []string) ([]string, error) {
	var operands []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return operands, nil
		}
		if len(args) > len(fs.Args()) && args[len(args)-len(fs.Args())-1] == "--" {
			return append(operands, fs.Args()...), nil
		}
		operands = append(operands, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// flagGiven reports whether the arguments set the flag name, also to an
// empty value. An identity check with an empty value is a mistake in the
// caller, so a command refuses it rather than act without the check.
func flagGiven(fs *flag.FlagSet, name string) bool {
	given := false
	fs.Visit(func(f *flag.Flag) { given = given || f.Name == name })
	return given
}

// WriteFlags lists the flags of fs under a "Flags:" heading.
func WriteFlags(w io.Writer, fs *flag.FlagSet) {
	const col = 22
	var b strings.Builder
	any := false
	synopsis := completionCmds[fs.Name()].usage
	fs.VisitAll(func(f *flag.Flag) {
		if !any {
			b.WriteString("\nFlags:\n")
			any = true
		}
		name, text := flag.UnquoteUsage(f)
		if word := valueWord(synopsis, f.Name); word != "" && name != "" {
			name = word
		}
		switch name {
		case "string", "value":
			name = "VALUE"
		case "int", "uint", "uint64", "int64", "float":
			name = "N"
		case "duration":
			name = "DURATION"
		}
		head := "  -" + f.Name
		if name != "" {
			head += " " + name
		}
		text = capitalize(text)
		if d := f.DefValue; d != "" && d != "0" && d != "false" && d != "[]" && !strings.Contains(text, "default") {
			text += " (default " + d + ")"
		}
		if len(head) >= col-1 {
			b.WriteString(head + "\n" + strings.Repeat(" ", col))
		} else {
			b.WriteString(head + strings.Repeat(" ", col-len(head)))
		}
		b.WriteString(wrapAt(text, 80-col, strings.Repeat(" ", col)) + "\n")
	})
	io.WriteString(w, b.String())
}

// valueWords has the words for the values of flags that more than one command
// has, so that the help always uses the same one.
var valueWords = map[string]string{
	"image": "IMAGE", "in": "PATH", "kernel": "FILE", "key": "FILE", "listen": "ADDRESS", "max-mib": "MIB",
	"memory": "MIB", "memory-mib": "MIB", "name": "NAME", "out": "PATH", "peers-dir": "DIR", "policy-out": "FILE",
	"port": "PORT", "resolv-conf": "FILE", "root": "DIR", "saved": "FILE", "scratch": "MIB", "stage": "DIR",
	"t": "SECONDS", "to": "DIR", "wait": "SECONDS", "writable": "DIR",
}

// valueWord is the word for the value of a flag: the one in the usage lines,
// such as SECONDS in "[-t SECONDS]", or the usual one. It can be empty.
func valueWord(usage, flag string) string {
	m := regexp.MustCompile(`[ [|]-` + regexp.QuoteMeta(flag) + ` ([A-Z][A-Z_=-]*(?:\.[a-z]+)?)`).FindStringSubmatch(usage)
	if m == nil {
		return valueWords[flag]
	}
	return m[1]
}

// capitalize upper-cases the first letter of s.
func capitalize(s string) string {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return s
	}
	return string(s[0]-'a'+'A') + s[1:]
}

// wrapAt breaks s into lines of at most width bytes, joining them with a
// newline and indent.
func wrapAt(s string, width int, indent string) string {
	return wrapFields(strings.Fields(s), width, width, indent)
}

// usageWords splits a usage line into words, keeping each bracketed group
// such as "[-image IMAGE]" whole so that a wrap never splits an option from
// its value.
func usageWords(s string) []string {
	var words []string
	depth := 0
	for _, w := range strings.Fields(s) {
		if depth > 0 {
			words[len(words)-1] += " " + w
		} else {
			words = append(words, w)
		}
		depth += strings.Count(w, "[") - strings.Count(w, "]")
		depth = max(depth, 0)
	}
	return words
}

// wrapFields joins words into lines of at most first bytes for the first
// line and rest bytes for the others.
func wrapFields(words []string, first, rest int, indent string) string {
	var lines []string
	line := ""
	for _, word := range words {
		width := first
		if len(lines) > 0 {
			width = rest
		}
		if line != "" && len(line)+1+len(word) > width {
			lines = append(lines, line)
			line = word
			continue
		}
		if line == "" {
			line = word
		} else {
			line += " " + word
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n"+indent)
}

// helpColumns is the widest line help text may print.
const helpColumns = 80

// columnLine matches a two-column help row, "  -name VALUE   description" or
// "  scuro thing ARG   description": everything up to the first gap of two or
// more spaces is the left column.
var columnLine = regexp.MustCompile(`^(\s*\S(?:.*?\S)?\s{2,})\S`)

// fitWidth wraps every line of help text s that is wider than helpColumns.
// A two-column row continues under its right column, a usage line under the
// command's arguments, and an indented line at its own indent. A top-level
// prose line hands its overflow to the next line of the same paragraph, so
// that the paragraph is filled again rather than broken into short pieces.
func fitWidth(s string) string {
	lines := strings.Split(s, "\n")
	var out []string
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if len(line) <= helpColumns {
			out = append(out, line)
			continue
		}
		indent := line[:len(line)-len(strings.TrimLeft(line, " "))]
		text := line[len(indent):]
		if m := columnLine.FindStringSubmatch(line); m != nil && len(m[1]) <= helpColumns/2 {
			pad := strings.Repeat(" ", len(m[1]))
			out = append(out, m[1]+wrapAt(line[len(m[1]):], helpColumns-len(pad), pad))
			continue
		}
		if isUsageLine(text) {
			// Continuation lines start under the command's arguments, so
			// they, not only the first line, must fit.
			pad := strings.Repeat(" ", len("Usage: scuro "))
			out = append(out, indent+wrapFields(usageWords(text), helpColumns-len(indent), helpColumns-len(pad), pad))
			continue
		}
		wrapped := strings.Split(wrapAt(text, helpColumns-len(indent), indent), "\n")
		if len(wrapped) > 1 && i+1 < len(lines) && continuesProse(lines[i+1], indent) {
			out = append(out, indent+wrapped[0])
			rest := strings.TrimLeft(strings.Join(wrapped[1:], " "), " ")
			lines[i+1] = indent + rest + " " + lines[i+1][len(indent):]
			continue
		}
		out = append(out, indent+strings.Join(wrapped, "\n"))
	}
	return strings.Join(out, "\n")
}

// continuesProse reports whether next carries on the paragraph of a line
// indented by indent: it has the same indent and is not a usage line, a
// two-column row or a heading.
func continuesProse(next, indent string) bool {
	if !strings.HasPrefix(next, indent) {
		return false
	}
	text := next[len(indent):]
	return text != "" && text[0] != ' ' && text[0] != '-' && !isUsageLine(text) &&
		!strings.HasSuffix(text, ":") && columnLine.FindString(next) == ""
}

// isUsageLine reports whether s, without its indent, is a usage line.
func isUsageLine(s string) bool {
	return strings.HasPrefix(s, "Usage: ") || strings.HasPrefix(s, "scuro ") || strings.HasPrefix(s, "sudo scuro ")
}
