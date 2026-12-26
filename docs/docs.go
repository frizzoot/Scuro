// Package docs gives the program the list of guides in index.json. The list
// is the one map of the documentation: `scuro help guide`, docs/README.md and
// the website's documentation reader all follow it, in its order and groups.
package docs

import (
	_ "embed"

	"scuro/internal/strictjson"
)

//go:embed index.json
var indexJSON []byte

// Page is one entry of index.json.
type Page struct {
	// Name is the guide's name in `scuro help guide NAME`, and its file in
	// docs/ without ".md".
	Name string `json:"name"`
	// Path is set only for a page outside docs/, such as README.md. Such a
	// page is on the website, but it is not a guide in `scuro help`.
	Path     string   `json:"path,omitempty"`
	Title    string   `json:"title"`
	Group    string   `json:"group"`
	About    string   `json:"about"`
	Keywords []string `json:"keywords,omitempty"`
	// Commands are the top-level commands the page explains. Their help
	// ends with a pointer to it.
	Commands []string `json:"commands,omitempty"`
}

// Index is index.json: the groups in order, then the pages in order.
type Index struct {
	Groups []string `json:"groups"`
	Pages  []Page   `json:"pages"`
}

// Load reads the embedded index.json. It panics on a bad file, which the
// tests in this package catch first.
func Load() Index {
	var ix Index
	if err := strictjson.Unmarshal(indexJSON, &ix); err != nil {
		panic("docs/index.json: " + err.Error())
	}
	return ix
}

// Guides are the pages in docs/, in order: the guides `scuro help guide`
// can show.
func (ix Index) Guides() []Page {
	var out []Page
	for _, p := range ix.Pages {
		if p.Path == "" {
			out = append(out, p)
		}
	}
	return out
}

// File is the page's path from the top of the repository.
func (p Page) File() string {
	if p.Path != "" {
		return p.Path
	}
	return "docs/" + p.Name + ".md"
}

// GuideFor is the guide that explains a top-level command.
func (ix Index) GuideFor(command string) (Page, bool) {
	for _, p := range ix.Guides() {
		for _, c := range p.Commands {
			if c == command {
				return p, true
			}
		}
	}
	return Page{}, false
}
