package cli

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// renderGuide turns one of the Markdown guides into terminal text for
// `scuro help guide NAME`: headings stand out, paragraphs and list items are
// wrapped to width, code blocks are indented, link targets inside the guides
// are dropped and tables become aligned columns (or one block per row when
// they do not fit). With styled, headings and emphasis are bold.
func renderGuide(md string, width int, styled bool) string {
	if width < 40 {
		width = 40
	}
	r := guideRenderer{width: width, styled: styled}
	lines := strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trim := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trim, "```"):
			r.flush()
			var code []string
			for i++; i < len(lines) && !strings.HasPrefix(strings.TrimSpace(lines[i]), "```"); i++ {
				code = append(code, lines[i])
			}
			r.code(code)
		case strings.HasPrefix(trim, "<!--"):
			for !strings.Contains(lines[i], "-->") && i+1 < len(lines) {
				i++
			}
		case trim == "":
			r.flush()
		case strings.HasPrefix(trim, "#"):
			r.flush()
			level := len(trim) - len(strings.TrimLeft(trim, "#"))
			r.heading(level, strings.TrimSpace(trim[level:]))
		case strings.HasPrefix(trim, "|"):
			r.flush()
			var rows []string
			for ; i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), "|"); i++ {
				rows = append(rows, strings.TrimSpace(lines[i]))
			}
			i--
			r.table(rows)
		case listMarker.MatchString(trim) && (r.kind == "" || r.kind == "list" || r.kind == "para"):
			r.flush()
			m := listMarker.FindString(trim)
			r.kind, r.marker = "list", strings.TrimSpace(m)
			r.indent = len(line) - len(strings.TrimLeft(line, " "))
			r.text = []string{strings.TrimSpace(trim[len(m):])}
		case strings.HasPrefix(trim, ">"):
			if r.kind != "quote" {
				r.flush()
				r.kind = "quote"
			}
			r.text = append(r.text, strings.TrimSpace(strings.TrimPrefix(trim, ">")))
		case mdLink.FindString(trim) == trim && !strings.Contains(mdLink.FindStringSubmatch(trim)[2], "://"):
			// A line that is only a link to another guide means nothing here.
		default:
			if r.kind == "" {
				// An indented paragraph continues the list item above it.
				r.kind, r.indent = "para", len(line)-len(strings.TrimLeft(line, " "))
			}
			r.text = append(r.text, trim)
		}
	}
	r.flush()
	return strings.TrimRight(r.out.String(), "\n") + "\n"
}

var (
	listMarker = regexp.MustCompile(`^([-*+]|\d+\.) `)
	mdLink     = regexp.MustCompile(`\[([^\]]+)\]\(([^)\s]+)\)`)
	mdBold     = regexp.MustCompile(`\*\*([^*]+)\*\*`)
	mdCode     = regexp.MustCompile("`([^`]+)`")
	mdTags     = regexp.MustCompile(`</?(br|kbd|sup|sub)\s*/?>`)
)

type guideRenderer struct {
	out    strings.Builder
	width  int
	styled bool
	kind   string // "", "para", "list" or "quote"
	marker string
	indent int
	text   []string
	blank  bool
}

const guideIndent = "  "

func (r *guideRenderer) bold(s string) string {
	if !r.styled {
		return s
	}
	return "\033[1m" + s + "\033[0m"
}

// inline drops Markdown markup from a run of text. Links to other guides keep
// only their text; a link to a web page keeps its address.
func (r *guideRenderer) inline(s string) string {
	s = mdTags.ReplaceAllString(s, " ")
	s = mdLink.ReplaceAllStringFunc(s, func(m string) string {
		p := mdLink.FindStringSubmatch(m)
		if strings.HasPrefix(p[2], "http://") || strings.HasPrefix(p[2], "https://") {
			return p[1] + " (" + p[2] + ")"
		}
		return p[1]
	})
	s = mdBold.ReplaceAllString(s, "$1")
	s = mdCode.ReplaceAllString(s, "$1")
	return strings.ReplaceAll(s, `\|`, "|")
}

func (r *guideRenderer) gap() {
	if !r.blank && r.out.Len() > 0 {
		r.out.WriteString("\n")
	}
	r.blank = true
}

func (r *guideRenderer) write(s string) {
	r.out.WriteString(s + "\n")
	r.blank = false
}

func (r *guideRenderer) heading(level int, text string) {
	text = r.inline(text)
	r.gap()
	if level == 1 {
		text = strings.ToUpper(text)
	}
	r.write(r.bold(text))
	r.blank = level > 1 // the first paragraph follows a section title directly
	if level == 1 {
		r.gap()
	}
}

// flush writes the paragraph, list item or quote collected so far.
func (r *guideRenderer) flush() {
	if r.kind == "" {
		return
	}
	text := r.inline(strings.Join(r.text, " "))
	switch r.kind {
	case "list":
		lead := guideIndent + strings.Repeat(" ", r.indent)
		mark := "•"
		if r.marker != "-" && r.marker != "*" && r.marker != "+" {
			mark = r.marker
		}
		first := lead + mark + " "
		r.wrap(text, first, lead+strings.Repeat(" ", utf8.RuneCountInString(mark)+1))
	case "quote":
		r.gap()
		r.wrap(text, guideIndent+"│ ", guideIndent+"│ ")
		r.gap()
	default:
		if !r.blank {
			r.gap()
		}
		lead := guideIndent + strings.Repeat(" ", r.indent)
		r.wrap(text, lead, lead)
		r.gap()
	}
	r.kind, r.text = "", nil
}

func (r *guideRenderer) wrap(text, first, rest string) {
	for _, l := range wrapWords(text, r.width-utf8.RuneCountInString(first), r.width-utf8.RuneCountInString(rest)) {
		r.write(first + l)
		first = rest
	}
}

// wrapWords breaks text into lines of at most first runes, then at most rest.
// A word longer than a line stays whole.
func wrapWords(text string, first, rest int) []string {
	var lines []string
	line, limit := "", first
	for _, w := range strings.Fields(text) {
		switch {
		case line == "":
			line = w
		case utf8.RuneCountInString(line)+1+utf8.RuneCountInString(w) <= limit:
			line += " " + w
		default:
			lines = append(lines, line)
			line, limit = w, rest
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

func (r *guideRenderer) code(lines []string) {
	r.gap()
	for _, l := range lines {
		r.write(strings.TrimRight(guideIndent+"    "+l, " "))
	}
	r.gap()
}

// table prints rows as aligned columns, or, when they do not fit, each row
// as a block of "Heading: value" lines.
func (r *guideRenderer) table(rows []string) {
	var cells [][]string
	for _, row := range rows {
		row = strings.TrimSuffix(strings.TrimPrefix(row, "|"), "|")
		parts := splitCells(row)
		sep := true
		for _, p := range parts {
			if strings.Trim(strings.TrimSpace(p), ":-") != "" {
				sep = false
			}
		}
		if sep {
			continue
		}
		for j := range parts {
			parts[j] = r.inline(strings.TrimSpace(parts[j]))
		}
		cells = append(cells, parts)
	}
	if len(cells) == 0 {
		return
	}
	cols := len(cells[0])
	widths := make([]int, cols)
	for _, row := range cells {
		for j := 0; j < cols && j < len(row); j++ {
			widths[j] = max(widths[j], utf8.RuneCountInString(row[j]))
		}
	}
	total := len(guideIndent) + 2*(cols-1)
	for _, w := range widths {
		total += w
	}
	r.gap()
	if total <= r.width {
		for i, row := range cells {
			var b strings.Builder
			for j := 0; j < cols; j++ {
				cell := ""
				if j < len(row) {
					cell = row[j]
				}
				if j < cols-1 {
					cell += strings.Repeat(" ", widths[j]-utf8.RuneCountInString(cell)+2)
				}
				b.WriteString(cell)
			}
			line := guideIndent + strings.TrimRight(b.String(), " ")
			if i == 0 {
				line = guideIndent + r.bold(strings.TrimRight(b.String(), " "))
			}
			r.write(line)
		}
		r.gap()
		return
	}
	head := cells[0]
	for _, row := range cells[1:] {
		for j := 0; j < cols && j < len(row); j++ {
			if row[j] == "" {
				continue
			}
			if j == 0 {
				r.wrap(row[j], guideIndent+"• ", guideIndent+"  ")
				continue
			}
			label := head[j] + ": "
			r.wrap(label+row[j], guideIndent+"    ", guideIndent+"      ")
		}
		r.gap()
	}
}

// splitCells splits a table row on "|" that are not escaped or inside code.
func splitCells(row string) []string {
	var cells []string
	var b strings.Builder
	code := false
	for i := 0; i < len(row); i++ {
		c := row[i]
		switch {
		case c == '\\' && i+1 < len(row) && row[i+1] == '|':
			b.WriteString(`\|`)
			i++
		case c == '`':
			code = !code
			b.WriteByte(c)
		case c == '|' && !code:
			cells = append(cells, b.String())
			b.Reset()
		default:
			b.WriteByte(c)
		}
	}
	return append(cells, b.String())
}
