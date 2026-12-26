package docs

import (
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the page tables in docs/README.md from index.json")

// TestIndexCoversEveryPage: every page in docs/ is in index.json once, every
// page there exists, and the pages come group by group in the order of
// "groups".
func TestIndexCoversEveryPage(t *testing.T) {
	ix := Load()
	seen := map[string]bool{}
	last := -1
	for _, p := range ix.Pages {
		if seen[p.Name] {
			t.Errorf("%s is listed twice", p.Name)
		}
		seen[p.Name] = true
		g := slices.Index(ix.Groups, p.Group)
		switch {
		case g < 0:
			t.Errorf("%s: group %q is not in groups", p.Name, p.Group)
		case g < last:
			t.Errorf("%s: group %q comes after a later group; keep each group's pages together, in the order of groups", p.Name, p.Group)
		default:
			last = g
		}
		if p.Title == "" || p.About == "" {
			t.Errorf("%s: needs a title and an about line", p.Name)
		}
		if _, err := os.Stat(filepath.Join("..", p.File())); err != nil {
			t.Errorf("%s: %v", p.Name, err)
		}
	}
	files, _ := filepath.Glob("*.md")
	for _, f := range files {
		name := strings.TrimSuffix(f, ".md")
		if name == "README" {
			continue
		}
		if !seen[name] {
			t.Errorf("docs/%s is not in docs/index.json; add it to the group it belongs to", f)
		}
	}
	for _, g := range ix.Groups {
		if !slices.ContainsFunc(ix.Pages, func(p Page) bool { return p.Group == g }) {
			t.Errorf("group %q has no pages", g)
		}
	}
}

const tablesStart, tablesEnd = "<!-- Made from index.json: go test ./docs -update -->", "<!-- End of the tables made from index.json -->"

// readmeTables is the part of docs/README.md made from index.json: one
// section per group, one row per page.
func readmeTables(ix Index) string {
	var b strings.Builder
	b.WriteString(tablesStart + "\n")
	for _, g := range ix.Groups {
		b.WriteString("\n## " + g + "\n\n| Page | What it covers |\n|---|---|\n")
		for _, p := range ix.Pages {
			if p.Group != g {
				continue
			}
			link := p.Name + ".md"
			if p.Path != "" {
				link = "../" + p.Path
			}
			b.WriteString("| [" + p.Title + "](" + link + ") | " + p.About + " |\n")
		}
	}
	b.WriteString("\n" + tablesEnd)
	return b.String()
}

// TestReadmeFollowsIndex: the page tables in docs/README.md are the ones
// index.json makes.
func TestReadmeFollowsIndex(t *testing.T) {
	data, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	before, rest, ok1 := strings.Cut(text, tablesStart)
	_, after, ok2 := strings.Cut(rest, tablesEnd)
	if !ok1 || !ok2 {
		t.Fatalf("docs/README.md lacks the lines %q and %q around its page tables", tablesStart, tablesEnd)
	}
	want := before + readmeTables(Load()) + after
	if want == text {
		return
	}
	if *update {
		if err := os.WriteFile("README.md", []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Error("the page tables in docs/README.md differ from docs/index.json. Run: go test ./docs -update")
}

func TestGuideFor(t *testing.T) {
	ix := Load()
	owner := map[string]string{}
	for _, p := range ix.Pages {
		if p.Path != "" && len(p.Commands) > 0 {
			t.Errorf("%s: only a guide in docs/ can explain commands", p.Name)
		}
		for _, c := range p.Commands {
			if o, ok := owner[c]; ok {
				t.Errorf("%s is explained by both %s and %s; name one guide", c, o, p.Name)
			}
			owner[c] = p.Name
		}
	}
	if p, ok := ix.GuideFor("vault"); !ok || p.Name != "storage" {
		t.Errorf("GuideFor(vault) = %v, %v", p.Name, ok)
	}
}

// TestNoHereDocuments: no code block writes a file with a here-document.
// The guides in `scuro help guide` and on the site show code blocks
// indented, and a terminator copied with its indent never ends the
// document: the pasted shell waits for more input or takes in the lines
// that follow.
func TestNoHereDocuments(t *testing.T) {
	files, _ := filepath.Glob("*.md")
	files = append(files, "../README.md", "../skills/scuro/SKILL.md")
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		in := false
		for i, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "```") {
				in = !in
				continue
			}
			if in && strings.Contains(strings.ReplaceAll(line, "<<<", ""), "<<") {
				t.Errorf("%s:%d: a here-document; write the file with printf instead", f, i+1)
			}
		}
	}
}

// TestPreviewHasItsOwnBlock: a code block never holds a command both with
// and without -dry-run. A reader who copies the preview must get only the
// preview, and read it before the change runs.
func TestPreviewHasItsOwnBlock(t *testing.T) {
	files, _ := filepath.Glob("*.md")
	files = append(files, "../README.md")
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var block []string
		in := false
		for i, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "```") {
				if in {
					if cmd := previewAndChange(block); cmd != "" {
						t.Errorf("%s:%d: one block previews and runs %q; put the preview in a block of its own", f, i+1, cmd)
					}
				}
				in, block = !in, nil
				continue
			}
			if in {
				block = append(block, line)
			}
		}
	}
}

// previewAndChange is the command that a block runs both with -dry-run and
// without it, or "".
func previewAndChange(block []string) string {
	previews, changes := map[string]bool{}, map[string]bool{}
	for _, line := range block {
		line = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line), "&&"))
		line = strings.TrimPrefix(line, "sudo ")
		if !strings.HasPrefix(line, "scuro ") {
			continue
		}
		var words []string
		dry := false
		for _, w := range strings.Fields(line) {
			if w == "-dry-run" || w == "--dry-run" {
				dry = true
				continue
			}
			words = append(words, w)
		}
		cmd := strings.Join(words, " ")
		if dry {
			previews[cmd] = true
		} else {
			changes[cmd] = true
		}
	}
	for cmd := range previews {
		if changes[cmd] {
			return cmd
		}
	}
	return ""
}
