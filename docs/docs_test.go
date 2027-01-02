package docs

import (
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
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

var (
	mdFence   = regexp.MustCompile("(?ms)^ *```.*?^ *```")
	mdHeading = regexp.MustCompile(`(?m)^#{1,6} +(.+?) *$`)
	mdLink    = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	mdNotSlug = regexp.MustCompile(`[^\p{L}\p{N}_\- ]`)
)

// headings are the link targets that GitHub makes from the headings of a page.
func headings(md string) map[string]bool {
	out, seen := map[string]bool{}, map[string]int{}
	for _, h := range mdHeading.FindAllStringSubmatch(mdFence.ReplaceAllString(md, ""), -1) {
		text := regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`).ReplaceAllString(h[1], "$1")
		slug := strings.ReplaceAll(mdNotSlug.ReplaceAllString(strings.ToLower(text), ""), " ", "-")
		if n := seen[slug]; n > 0 {
			out[fmt.Sprintf("%s-%d", slug, n)] = true
		} else {
			out[slug] = true
		}
		seen[slug]++
	}
	return out
}

// TestLinks: every link from a Markdown file to another file of the repository
// names a file that exists, and a heading that this file has. Without this test,
// a new title of a section would leave dead links on other pages.
func TestLinks(t *testing.T) {
	read := func(file string) string {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	links := 0
	err := filepath.WalkDir("..", func(file string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && file != ".." && strings.HasPrefix(d.Name(), "."):
			return filepath.SkipDir
		case d.IsDir() || filepath.Ext(file) != ".md":
			return nil
		}
		for _, m := range mdLink.FindAllStringSubmatch(mdFence.ReplaceAllString(read(file), ""), -1) {
			if strings.Contains(m[1], ":") { // a web or mail address
				continue
			}
			to, heading, _ := strings.Cut(m[1], "#")
			target := file
			if to != "" {
				target = filepath.Join(filepath.Dir(file), to)
			}
			links++
			if _, err := os.Stat(target); err != nil {
				t.Errorf("%s: the link %s names a file that does not exist", file, m[1])
			} else if heading != "" && filepath.Ext(target) == ".md" && !headings(read(target))[heading] {
				t.Errorf("%s: the link %s names a heading that does not exist", file, m[1])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if links < 100 {
		t.Errorf("only %d links were found, so the test does not read the pages correctly", links)
	}
}

// newestRelease is the tag of the newest release: the first heading of the
// changelog that is not in development. VERSION must agree with the changelog.
func newestRelease(t *testing.T) string {
	t.Helper()
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join("..", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	var headings []string
	for line := range strings.Lines(read("CHANGELOG.md")) {
		if h, ok := strings.CutPrefix(line, "## "); ok {
			headings = append(headings, strings.TrimSpace(h))
		}
	}
	version := strings.TrimSpace(read("VERSION"))
	want := version
	if next, ok := strings.CutSuffix(version, "-dev"); ok {
		want = next + " (in development)"
	}
	if len(headings) == 0 || headings[0] != want {
		t.Fatalf("CHANGELOG.md starts with %q, but VERSION is %s. Start it with the heading %q", headings[:min(1, len(headings))], version, want)
	}
	if want != version {
		headings = headings[1:]
	}
	if len(headings) == 0 {
		t.Fatal("CHANGELOG.md has no release")
	}
	return headings[0]
}

// TestCommandsUseTheRelease: main has unfinished work, so a command that gets
// the source names the tag of the newest release. The recipe for a package
// install asks the installed program for its tag.
func TestCommandsUseTheRelease(t *testing.T) {
	release := newestRelease(t)
	named := regexp.MustCompile(`(?:--branch |\btag=|Scuro/tree/)(v[0-9][\w.-]*)`)
	files, _ := filepath.Glob("*.md")
	files = append(files, "../README.md", "../skills/scuro/SKILL.md")
	found := false
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(data), "\n") {
			if strings.Contains(line, "git clone ") && strings.Contains(line, "/Scuro.git") &&
				!strings.Contains(line, "--branch ") && !strings.Contains(line, "--no-checkout ") {
				t.Errorf("%s:%d: this clones main; name the release with --branch %s", f, i+1, release)
			}
			for _, m := range named.FindAllStringSubmatch(line, -1) {
				found = true
				if m[1] != release {
					t.Errorf("%s:%d: names %s, but the newest release is %s", f, i+1, m[1], release)
				}
			}
		}
	}
	if !found {
		t.Error("no guide names the release")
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
