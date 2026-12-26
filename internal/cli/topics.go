package cli

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"scuro/docs"
	"scuro/internal/term"
)

// guides are the pages of docs/index.json that `scuro help guide` shows.
var guideIndex = docs.Load()

// guideNamed finds a guide by its name, the name of its file in docs/
// without ".md".
func guideNamed(name string) (docs.Page, bool) {
	for _, p := range guideIndex.Guides() {
		if p.Name == name {
			return p, true
		}
	}
	return docs.Page{}, false
}

// docDirs are where an installed Scuro keeps its guides, then the checkout
// the running program was built in.
func docDirs() []string {
	dirs := []string{"/usr/share/doc/scuro", "/usr/local/share/doc/scuro"}
	if exe, err := os.Executable(); err == nil {
		dirs = append(dirs, filepath.Join(filepath.Dir(exe), "..", "docs"))
	}
	return dirs
}

// listGuides prints the guides, in the groups of docs/index.json.
func listGuides(stdout io.Writer) {
	var b strings.Builder
	b.WriteString("Usage: scuro help guide NAME\n")
	for _, g := range guideIndex.Groups {
		var rows [][2]string
		for _, p := range guideIndex.Guides() {
			if p.Group == g {
				rows = append(rows, [2]string{p.Name, p.About})
			}
		}
		if len(rows) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n%s\n", g)
		for _, r := range rows {
			fmt.Fprintf(&b, "  %-18s %s\n", r[0], r[1])
		}
	}
	io.WriteString(stdout, fitWidth(b.String()))
}

// showGuideFile prints the guide p from the installed guides.
func showGuideFile(p docs.Page, stdout, stderr io.Writer) int {
	for _, dir := range docDirs() {
		data, err := os.ReadFile(filepath.Join(dir, p.Name+".md"))
		if err == nil {
			showGuide(string(data), stdout)
			return 0
		}
	}
	term.UIErr(stderr, "The guide "+p.Name+".md is not installed on this host", "Install Scuro again to get the guides")
	return 1
}

// showGuide prints a guide as terminal text. On a terminal it fits the window
// (up to 100 columns) and goes through less when it is longer than a screen.
func showGuide(md string, stdout io.Writer) {
	f, tty := stdout.(*os.File)
	if !tty || !term.IsTTY(stdout) {
		io.WriteString(stdout, renderGuide(md, 80, false))
		return
	}
	w, h := term.TermSize(int(f.Fd()))
	text := renderGuide(md, min(w, 100)-1, os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb")
	if less, err := exec.LookPath("less"); err == nil && strings.Count(text, "\n") >= h {
		cmd := exec.Command(less, "-RFX")
		cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(text), f, os.Stderr
		if cmd.Run() == nil {
			return
		}
	}
	io.WriteString(stdout, text)
}
