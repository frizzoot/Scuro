package cli

import (
	"fmt"
	"io"
	"strings"

	"scuro/internal/term"
)

// Terminal output helpers, matching packaging/ui.sh: "OK: ...", "Error: ...",
// "Warning: ...", "Hint: ...". Messages start with a capital letter (see
// sentence). Colour is used only when the writer is a terminal and
// NO_COLOR is unset, so pipes, logs and tests get plain text. Colours mean one
// thing everywhere: green = done, yellow = look at this, red = failed, dim = detail. Results of a
// command go to stdout; errors, warnings and hints go to stderr. Commands whose
// stdout is data (ps, logs, firewall, forward -stdio) print no extra lines there.

// uiProgress says what is happening, before the result. It is not indented, so
// it reads apart from the detail lines that follow a result.
func uiProgress(w io.Writer, format string, a ...any) {
	fmt.Fprintf(w, "%s\n", term.Paint(w, term.AnsiDim, term.Sentence(term.Tidy(fmt.Sprintf(format, term.SafeArgs(a)...)))))
}

// writeNoteRows is writeRows for the follow-up lines under a result: indented
// four spaces like uiNote.
func writeNoteRows(w io.Writer, rows [][2]string) {
	var b strings.Builder
	term.WriteRows(&b, rows)
	for _, line := range strings.Split(strings.TrimRight(b.String(), "\n"), "\n") {
		fmt.Fprintf(w, "    %s\n", line)
	}
}
