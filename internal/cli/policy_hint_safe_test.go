package cli

import (
	"bytes"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/term"
)

// unsafeNameParts are characters a file name can carry that must never
// reach a terminal from a policy error or hint: an escape sequence (inert
// here: the buffer is not a terminal), a bell, line breaks, a tab, a C1
// control and a direction override.
var unsafeNameParts = map[string]string{
	"escape":    "\x1b]0;title\x07",
	"bell":      "\a",
	"newline":   "\nOK: forged",
	"return":    "\rOK: forged",
	"tab":       "\t",
	"c1":        "\u009b31m",
	"rtl":       "\u202e",
	"isolation": "\u2066",
}

// plainOutput reports any byte of out that is a control character other
// than the line break that ends a line, or a direction or invisible format
// character.
func plainOutput(t *testing.T, label, out string) {
	t.Helper()
	for _, r := range out {
		if (r < 0x20 && r != '\n') || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x202e || r == 0x2066 {
			t.Errorf("%s: control character %U in output:\n%q", label, r, out)
			return
		}
	}
}

func lineCount(s string) int { return strings.Count(s, "\n") }

// Every policy command that names a file in an error or hint prints the
// file name as one line of plain text: the Error and Hint lines stay two
// lines, and stdout stays empty.
func TestPolicyShowHintsAreTerminalSafe(t *testing.T) {
	compose := "services:\n  web:\n    image: example\n"
	cases := []struct {
		name    string
		file    string // file name, with %s where the unsafe part goes
		content string
		run     func(path string, stdout, stderr io.Writer) int
	}{
		{"show invalid JSON", "bad%s.json", "{", func(p string, o, e io.Writer) int { return policyShowCmd([]string{p}, o, e) }},
		{"show Compose", "compose%s.yaml", compose, func(p string, o, e io.Writer) int { return policyShowCmd([]string{p}, o, e) }},
		{"check Compose", "compose%s.yaml", compose, func(p string, o, e io.Writer) int { return policyCmd([]string{"check", p}, o, e) }},
		{"routes Compose", "compose%s.yaml", compose, func(p string, o, e io.Writer) int { return policyRoutesCmd([]string{p}, o, e) }},
	}
	for _, c := range cases {
		for part, bad := range unsafeNameParts {
			dir := t.TempDir()
			path := filepath.Join(dir, strings.Replace(c.file, "%s", bad, 1))
			if err := os.WriteFile(path, []byte(c.content), 0o600); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			rc := c.run(path, &stdout, &stderr)
			label := c.name + "/" + part
			if rc != 1 {
				t.Errorf("%s: exit status %d, want 1", label, rc)
			}
			if stdout.Len() != 0 {
				t.Errorf("%s: stdout not empty: %q", label, stdout.String())
			}
			out := stderr.String()
			plainOutput(t, label, out)
			if lineCount(out) != 2 || !strings.HasPrefix(out, "Error: ") || !strings.Contains(out, "\n    Hint: ") {
				t.Errorf("%s: want one Error line and one Hint line:\n%s", label, out)
			}
			if strings.Contains(out, "\nOK:") {
				t.Errorf("%s: a file name started a line of its own:\n%s", label, out)
			}
		}
	}
}

// The same commands with ordinary names keep their full messages.
func TestPolicyShowHintOrdinaryNames(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "it's my policy.json")
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if rc := policyShowCmd([]string{path}, &stdout, &stderr); rc != 1 || stdout.Len() != 0 {
		t.Fatalf("rc=%d stdout=%q", rc, stdout.String())
	}
	if want := "Hint: Check the file: scuro policy check " + term.ShellWord(path) + "\n"; !strings.HasSuffix(stderr.String(), want) {
		t.Errorf("want the usable command %q in:\n%s", want, stderr.String())
	}
	if !strings.Contains(stderr.String(), "Error: "+path) {
		t.Errorf("error does not name the file:\n%s", stderr.String())
	}
}

// The suggested command checks the same file, or names no file at all.
func TestPolicyCheckHint(t *testing.T) {
	for path, want := range map[string]string{
		"/p/policy.json":      "Check the file: scuro policy check /p/policy.json",
		"/p/a b.json":         "Check the file: scuro policy check '/p/a b.json'",
		"/p/it's.json":        `Check the file: scuro policy check '/p/it'\''s.json'`,
		"/p/x.":               "Run scuro policy check FILE with the original file path",
		"~/x.json":            "Run scuro policy check FILE with the original file path",
		"/p/a\nb.json":        "Run scuro policy check FILE with the original file path",
		"/p/a\x1b[2Jb.json":   "Run scuro policy check FILE with the original file path",
		"/p/a\u202eb.json":    "Run scuro policy check FILE with the original file path",
		"/p/a\u0085b.json":    "Run scuro policy check FILE with the original file path",
		"/p/trailing space. ": "Check the file: scuro policy check '/p/trailing space. '",
	} {
		if got := policyCheckHint(path); got != want {
			t.Errorf("%q: got %q, want %q", path, got, want)
		}
	}
}

// A path no process argument can carry (NUL) still prints as one line when
// a file error names it.
func TestErrTextPathIsOneLine(t *testing.T) {
	err := &fs.PathError{Op: "open", Path: "/p/a\x00b\nc\x1b[2J", Err: fs.ErrNotExist}
	got := term.ErrText(err)
	if got != "cannot read /p/a?b?c?[2J: not found" {
		t.Errorf("got %q", got)
	}
}
