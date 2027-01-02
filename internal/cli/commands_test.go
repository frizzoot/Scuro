package cli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// noValueWord finds a flag whose value has no better name.
var noValueWord = regexp.MustCompile(`(?m)^  (-\S+) VALUE\b`)

// TestHelpFitsEightyColumns checks that `scuro help`, `scuro help -all`,
// and the help of every command in the command table, asked for with
// `scuro help PATH` or `scuro PATH -h`, starts with one usage block, exits
// 0 and prints no line wider than helpColumns.
func TestHelpFitsEightyColumns(t *testing.T) {
	check := func(name, text string) {
		for _, line := range strings.Split(text, "\n") {
			if len(line) > helpColumns {
				t.Errorf("%s: %d columns: %q", name, len(line), line)
			}
		}
	}
	for _, args := range [][]string{nil, {"-all"}} {
		var out, errOut bytes.Buffer
		if rc := helpCmd(args, &out, &errOut); rc != 0 {
			t.Fatalf("help %v: status %d: %s", args, rc, errOut.String())
		}
		check(fmt.Sprint("help ", args), out.String())
	}
	for _, c := range commandTable {
		words := strings.Fields(c.path)
		for _, args := range [][]string{append([]string{"help"}, words...), append(slices.Clone(words), "-h")} {
			name := strings.Join(args, " ")
			var out, errOut bytes.Buffer
			rc := run(args, &out, &errOut)
			if rc != 0 || errOut.Len() != 0 || !strings.HasPrefix(out.String(), "Usage:") {
				t.Errorf("%s: status %d, output %q, error %q", name, rc, firstLine(out.String()), firstLine(errOut.String()))
				continue
			}
			if n := strings.Count(out.String(), "Usage:"); n != 1 {
				t.Errorf("%s prints Usage: %d times", name, n)
			}
			if strings.Contains(out.String(), "Usage of") {
				t.Errorf("%s prints Go's own flag usage", name)
			}
			if strings.Contains(out.String(), `\n`) {
				t.Errorf("%s shows an escaped line break", name)
			}
			if m := noValueWord.FindStringSubmatch(out.String()); m != nil {
				t.Errorf("%s does not say what %s takes. Put a word for it into the usage line or between backquotes into the description", name, m[1])
			}
			if text, notes := strings.Fields(out.String()), strings.Fields(c.notes); strings.Count(strings.Join(text, " "), strings.Join(notes, " ")) != 1 && len(notes) > 0 {
				t.Errorf("%s does not show the notes of the command once", name)
			}
			check(name, out.String())
		}
	}
}

// TestCLIDocListsEveryCommand checks that the command table in docs/cli.md
// names every command and every action of one, except actions that only
// the installer or another command runs.
func TestCLIDocListsEveryCommand(t *testing.T) {
	data, err := os.ReadFile("../../docs/cli.md")
	if err != nil {
		t.Fatal(err)
	}
	doc, _, _ := strings.Cut(string(data), "## Reading the output")
	rows := map[string]string{}
	for _, line := range strings.Split(doc, "\n") {
		for _, c := range commandTable {
			if !strings.Contains(c.path, " ") && strings.Contains(line, "`"+c.path) {
				rows[c.path] += line
			}
		}
	}
	for _, c := range commandTable {
		top, action, nested := strings.Cut(c.path, " ")
		switch {
		case c.section == "Plumbing" || strings.Contains(c.about, "(run by") || top == "completion" && nested:
			continue
		case !nested:
			if rows[top] == "" {
				t.Errorf("docs/cli.md does not list %s", c.path)
			}
		case !strings.Contains(action, " ") && !strings.Contains(rows[top], "`"+action+"`") && !strings.Contains(rows[top], "`"+c.path+"`"):
			t.Errorf("docs/cli.md does not list %s", c.path)
		}
	}
}

// TestCLIDocFollowsHelpSections: the rows of the command table in
// docs/cli.md come in the order of `scuro help`, and the first row that names
// a command is in its section.
func TestCLIDocFollowsHelpSections(t *testing.T) {
	data, err := os.ReadFile("../../docs/cli.md")
	if err != nil {
		t.Fatal(err)
	}
	doc, _, _ := strings.Cut(string(data), "## Reading the output")
	_, doc, _ = strings.Cut(doc, "|---|---|---|---|\n")
	sectionOf := map[string]string{}
	last := 0
	for _, line := range strings.Split(strings.TrimSpace(doc), "\n") {
		cells := strings.Split(line, "|")
		if len(cells) < 5 {
			t.Fatalf("not a table row: %q", line)
		}
		// Words in parentheses are actions of the command before them.
		screen, commands := strings.TrimSpace(cells[1]), regexp.MustCompile(`\([^)]*\)`).ReplaceAllString(cells[3], "")
		i := slices.Index(overviewSections, screen)
		if i < last {
			t.Errorf("docs/cli.md: row %q is out of the order of scuro help (%s)", line, strings.Join(overviewSections, ", "))
		}
		last = max(last, i)
		for _, c := range commandTable {
			named := strings.Contains(commands, "`"+c.path+"`") || strings.Contains(commands, "`"+c.path+" ")
			if _, seen := sectionOf[c.path]; named && !seen && !strings.Contains(c.path, " ") {
				sectionOf[c.path] = screen
			}
		}
	}
	for path, screen := range sectionOf {
		c := completionCmds[path]
		if c.section != screen && c.section != "Experimental" && !(c.section == "Plumbing" && screen == "Other") {
			t.Errorf("docs/cli.md lists %s under %s, and scuro help under %s", path, screen, c.section)
		}
	}
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}

func TestImageSubcommandHelp(t *testing.T) {
	for subcommand, want := range map[string][]string{
		"sign":   {"-all", "-dir DIR", "-release N"},
		"keygen": {"-dir DIR"},
	} {
		for _, args := range [][]string{
			{"help", "image", subcommand},
			{"image", subcommand, "-h"},
			{"image", subcommand, "--help"},
		} {
			var out, stderr bytes.Buffer
			if rc := run(args, &out, &stderr); rc != 0 || stderr.Len() != 0 {
				t.Fatalf("%v: status %d, stderr %s", args, rc, &stderr)
			}
			for _, flag := range want {
				if !strings.Contains(out.String(), flag) {
					t.Errorf("%v: missing %s in %s", args, flag, &out)
				}
			}
			for _, line := range strings.Split(out.String(), "\n") {
				if len(line) > helpColumns {
					t.Errorf("%v: %d columns: %s", args, len(line), line)
				}
			}
		}
	}
}

func TestFitWidth(t *testing.T) {
	long := strings.Repeat("word ", 18) + "end"
	cases := []struct{ name, in, want string }{
		{"short", "Usage: scuro ps", "Usage: scuro ps"},
		{"column", "  -flag VALUE   " + long,
			"  -flag VALUE   word word word word word word word word word word word word word\n" +
				"                word word word word word end"},
		{"paragraph", long + " " + long + "\nlast line",
			"word word word word word word word word word word word word word word word word\n" +
				"word word end word word word word word word word word word word word word word\n" +
				"word word word word word end last line"},
		{"usage", "Usage: scuro thing " + long,
			"Usage: scuro thing word word word word word word word word word word word word\n" +
				"             word word word word word word end"},
	}
	for _, c := range cases {
		if got := fitWidth(c.in); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

// TestEveryCommandHasAGuide: each command docs/index.json names exists, and
// each command in `scuro help` has one guide that explains it.
func TestEveryCommandHasAGuide(t *testing.T) {
	for _, p := range guideIndex.Guides() {
		for _, c := range p.Commands {
			if _, ok := completionCmds[c]; !ok || strings.Contains(c, " ") {
				t.Errorf("docs/index.json: %s names %q, which is not a command", p.Name, c)
			}
		}
	}
	for _, c := range topCommands() {
		if _, ok := guideIndex.GuideFor(c); !ok {
			t.Errorf("no guide in docs/index.json explains %s; add it to the commands of one", c)
		}
	}
}

func TestHelpGuide(t *testing.T) {
	var out, errb strings.Builder
	if rc := helpCmd([]string{"guide"}, &out, &errb); rc != 0 || !strings.Contains(out.String(), "\nAssets\n") || !strings.Contains(out.String(), "  storage ") {
		t.Errorf("help guide = %d %q", rc, out.String())
	}
	out.Reset()
	if rc := helpCmd([]string{"guide", "storag"}, &out, &errb); rc != 2 || !strings.Contains(errb.String(), "Closest guide: scuro help guide storage") {
		t.Errorf("help guide storag = %d %q", rc, errb.String())
	}
	errb.Reset()
	if rc := helpCmd([]string{"policy"}, &out, &errb); rc != 0 || !strings.Contains(out.String(), "Read more: scuro help guide policy") {
		t.Errorf("help policy = %d %q", rc, out.String())
	}
}

// Options may come after the arguments, except where the arguments go to a program in the VM.
func TestHoistOptions(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{"flag after name", []string{"stop", "web", "-force"}, []string{"stop", "-force", "web"}},
		{"value flag after name", []string{"vault", "backup", "dev", "-recipient-file", "k", "-o", "f"}, []string{"vault", "backup", "-recipient-file", "k", "-o", "f", "dev"}},
		{"inline value", []string{"stop", "web", "-t=5"}, []string{"stop", "-t=5", "web"}},
		{"two dashes", []string{"rm", "web", "--y"}, []string{"rm", "--y", "web"}},
		{"already first", []string{"stop", "-force", "web"}, []string{"stop", "-force", "web"}},
		{"unknown stays", []string{"stop", "web", "-bogus", "-force"}, []string{"stop", "-force", "web", "-bogus"}},
		{"stdin dash is an argument", []string{"cp", "-", "web:/x"}, []string{"cp", "-", "web:/x"}},
		{"double dash ends options", []string{"rm", "web", "--", "-y"}, []string{"rm", "web", "--", "-y"}},
		{"help is left to help", []string{"stop", "web", "-h"}, []string{"stop", "web", "-h"}},
		{"the VM's program keeps its words", []string{"exec", "web", "ls", "-t", "5"}, []string{"exec", "web", "ls", "-t", "5"}},
		{"ssh keeps its words", []string{"ssh", "web", "ls", "-port"}, []string{"ssh", "web", "ls", "-port"}},
		{"own parser", []string{"secret", "set", "tok", "-type", "api_key"}, []string{"secret", "set", "tok", "-type", "api_key"}},
		{"no command", []string{"nothing", "-force"}, []string{"nothing", "-force"}},
	}
	for _, c := range cases {
		if got := hoistOptions(c.in); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v\n got %v\nwant %v", c.name, c.in, got, c.want)
		}
	}
	// Through the real command: the option after the file still applies.
	dir := t.TempDir()
	good := filepath.Join(dir, "p.json")
	if err := os.WriteFile(good, []byte(`{"version":1,"name":"p","image":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	run([]string{"policy", "check", good, "-json"}, &out, &errb)
	if !strings.HasPrefix(strings.TrimSpace(out.String()), "{") {
		t.Errorf("policy check FILE -json did not print JSON: %q %q", out.String(), errb.String())
	}
}

// A command that takes -json says so in its help, so scripts can find it.
func TestHelpShowsJSON(t *testing.T) {
	for _, c := range commandTable {
		if !slices.Contains(strings.Fields(c.flags), "json") {
			continue
		}
		args := append([]string{"help"}, strings.Fields(c.path)...)
		var out, errOut bytes.Buffer
		if rc := run(args, &out, &errOut); rc != 0 {
			t.Errorf("%s: status %d", strings.Join(args, " "), rc)
			continue
		}
		if !strings.Contains(out.String(), "-json") {
			t.Errorf("%s: no -json in help:\n%s", strings.Join(args, " "), &out)
		}
	}
}
