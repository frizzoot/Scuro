package dashboard

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestScreenSectionsDocumented fails when a section is added to a screen
// without its row in docs/dashboard.md, so the screens table cannot drift.
func TestScreenSectionsDocumented(t *testing.T) {
	b, err := os.ReadFile("../../docs/dashboard.md")
	if err != nil {
		t.Skip("docs not available:", err)
	}
	doc := string(b)
	for g, secs := range screenSections {
		name := screenNames[g]
		var row string
		for _, line := range strings.Split(doc, "\n") {
			if strings.Contains(line, "| "+name+" |") && strings.HasPrefix(line, "| `") {
				row = line
				break
			}
		}
		if row == "" {
			t.Errorf("docs/dashboard.md has no screens-table row for %s", name)
			continue
		}
		if len(secs) < 2 {
			continue
		}
		for _, s := range secs {
			if !strings.Contains(row, s.name) {
				t.Errorf("docs/dashboard.md row for %s does not name section %q: %s", name, s.name, row)
			}
		}
	}
}

// update rewrites the files made from the dashboard: the key tables in
// docs/dashboard.md and the website's demo frames.
var update = flag.Bool("update", false, "rewrite the key tables in docs/dashboard.md and the website's demo frames")

// guideKeys is the key table of one help topic, as docs/dashboard.md shows
// it: the same rows as the `?` screen.
func guideKeys(topic string) string {
	rows := helpGeneral
	if topic != "General" {
		rows = helpTopics[topic]
	}
	var b strings.Builder
	b.WriteString("| Where | Key | Action | What it does |\n| --- | --- | --- | --- |\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "| %s | `%s` | %s | %s |\n", r.group, r.keys, r.action, r.desc)
	}
	return b.String()
}

var keysBlock = regexp.MustCompile(`(?s)(<!-- keys: ([A-Za-z ]+) -->\n).*?(<!-- end of keys -->)`)

// TestGuideKeysFollowHelp: each key table in docs/dashboard.md is made from
// the help table of its topic, so the guide and `?` cannot drift. Run
// `go test ./internal/dashboard -update` after a
// change to the keys.
func TestGuideKeysFollowHelp(t *testing.T) {
	const path = "../../docs/dashboard.md"
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	seen := map[string]bool{}
	want := keysBlock.ReplaceAllStringFunc(doc, func(block string) string {
		m := keysBlock.FindStringSubmatch(block)
		topic := m[2]
		if _, ok := helpTopics[topic]; !ok && topic != "General" {
			t.Errorf("docs/dashboard.md names the help topic %q, which does not exist", topic)
			return block
		}
		seen[topic] = true
		return m[1] + guideKeys(topic) + m[3]
	})
	for topic := range helpTopics {
		if !seen[topic] {
			t.Errorf("docs/dashboard.md has no key table for %s", topic)
		}
	}
	if want == doc {
		return
	}
	if *update {
		if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Error("the key tables in docs/dashboard.md differ from the help tables. Run: go test ./internal/dashboard -update")
}

// The common tasks in docs/dashboard.md name places and choices as the
// dashboard shows them: each "Screen › Section" and each bold choice is a
// label in the code. A renamed label fails here, not in a reader's hands.
func TestGuideTasksNameRealLabels(t *testing.T) {
	b, err := os.ReadFile("../../docs/dashboard.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	start := strings.Index(doc, "## Common tasks")
	if start < 0 {
		t.Fatal(`docs/dashboard.md has no "Common tasks"`)
	}
	tasks := doc[start+1:]
	if end := strings.Index(tasks, "\n## "); end >= 0 {
		tasks = tasks[:end]
	}
	labels := map[string]bool{}
	literal := regexp.MustCompile(`"((?:[^"\\\n]|\\.)*)"`)
	for _, glob := range []string{"*.go", "../app/*.go"} {
		files, _ := filepath.Glob(glob)
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			src, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range literal.FindAllStringSubmatch(string(src), -1) {
				labels[m[1]] = true
			}
		}
	}
	for _, m := range regexp.MustCompile(`\*\*([^*]+)\*\*`).FindAllStringSubmatch(tasks, -1) {
		if name := m[1]; !strings.HasSuffix(name, ".") && !labels[name] {
			t.Errorf("a common task names the choice %q, which the dashboard does not show", name)
		}
	}
	for _, m := range regexp.MustCompile(`([A-Z][A-Za-z]*(?: [A-Z][A-Za-z]*)*) › ([A-Z][A-Za-z]*(?: [A-Z][A-Za-z]*)*)`).FindAllStringSubmatch(tasks, -1) {
		for _, name := range m[1:] {
			if name = strings.TrimPrefix(name, "On "); !labels[name] {
				t.Errorf("a common task names the place %q, which the dashboard does not show", name)
			}
		}
	}
}
