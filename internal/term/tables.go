package term

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"text/tabwriter"

	"scuro/internal/textsafe"
)

// IsTTY reports whether w is a terminal. Headers and "-" placeholders are for
// people only: scripts read `scuro ps` as bare lines starting with the VM name
// (and test it for emptiness), so piped output keeps its original shape.
func IsTTY(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// FormatMiB renders a size in MiB as 412M or 1.5G.
func FormatMiB(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%dM", n)
	}
	return fmt.Sprintf("%.1fG", float64(n)/1024)
}

// PsCol is one column of the table: a header and one cell per row. A cell may
// carry a colour.
type PsCol struct {
	Head  string
	Cells []string
	Style []string
	Right bool // numbers line up on the right
	Drop  int  // 0: always shown; otherwise columns with the lowest number go first when the window is too narrow
}

// PrintCols prints columns sized to their longest cell. The header is dim.
// The last column is not padded.
//
// sub, when not nil, gives a second line to print under row r (or "" for none),
// fitted to the window width tw (0: no limit).
func PrintCols(w io.Writer, cols []PsCol, sub func(r, tw int) string) {
	tw := 0
	cols = slices.Clone(cols)
	for i := range cols {
		// Names and errors come from elsewhere, and a line break in one would
		// start a line that looks like a row.
		cells := make([]string, len(cols[i].Cells))
		for r, c := range cols[i].Cells {
			cells[r] = textsafe.Line(c)
		}
		cols[i].Cells = cells
	}
	if f, ok := w.(*os.File); ok {
		tw, _ = TermSize(int(f.Fd()))
		cols = FitCols(cols, tw)
	}
	printColsAll(w, cols, sub, tw)
}

// FitCols drops the least important columns (lowest drop number first) until
// the table fits tw columns, so rows never wrap. With tw 0 there is no limit.
func FitCols(cols []PsCol, tw int) []PsCol {
	if tw <= 0 {
		return cols
	}
	for len(cols) > 1 {
		total := 2 * (len(cols) - 1)
		for _, c := range cols {
			wd := len([]rune(c.Head))
			for _, x := range c.Cells {
				wd = max(wd, len([]rune(x)))
			}
			total += wd
		}
		if total <= tw {
			break
		}
		best := -1
		for i, c := range cols {
			if c.Drop > 0 && (best < 0 || c.Drop < cols[best].Drop) {
				best = i
			}
		}
		if best < 0 {
			break
		}
		cols = append(append([]PsCol{}, cols[:best]...), cols[best+1:]...)
	}
	return cols
}

func printColsAll(w io.Writer, cols []PsCol, sub func(r, tw int) string, tw int) {
	if len(cols) == 0 {
		return
	}
	widths := make([]int, len(cols))
	for i, c := range cols {
		widths[i] = len(c.Head)
		for _, x := range c.Cells {
			widths[i] = max(widths[i], len([]rune(x)))
		}
	}
	line := func(cell func(i int) (string, string)) string {
		var b strings.Builder
		for i := range cols {
			text, style := cell(i)
			pad := strings.Repeat(" ", widths[i]-len([]rune(text)))
			if i == len(cols)-1 && !cols[i].Right {
				pad = ""
			}
			if cols[i].Right {
				b.WriteString(pad)
				pad = ""
			}
			if style != "" {
				b.WriteString(Paint(w, style, text))
			} else {
				b.WriteString(text)
			}
			b.WriteString(pad)
			if i < len(cols)-1 {
				b.WriteString("  ")
			}
		}
		return b.String()
	}
	head := line(func(i int) (string, string) { return cols[i].Head, "" })
	fmt.Fprintln(w, Paint(w, AnsiBold+AnsiDim, head))
	fmt.Fprintln(w, Paint(w, AnsiDim, strings.Repeat("─", len([]rune(head)))))
	for r := range cols[0].Cells {
		fmt.Fprintln(w, line(func(i int) (string, string) { return cols[i].Cells[r], cols[i].Style[r] }))
		if sub != nil {
			if l := sub(r, tw); l != "" {
				fmt.Fprintln(w, l)
			}
		}
	}
}

// Table is a list for people: the same look as `scuro ps` on a terminal, and
// the plain two-space layout (header, then rows) when piped.
type Table struct {
	Cols []PsCol
}

// NewTable starts a table with the given column heads (CAPITALS).
func NewTable(heads ...string) *Table {
	t := &Table{}
	for i, h := range heads {
		c := PsCol{Head: h}
		if i >= 2 {
			c.Drop = len(heads) - i // the last columns go first in a narrow window
		}
		t.Cols = append(t.Cols, c)
	}
	return t
}

// Add appends a row. The first cell is the name and is bold.
func (t *Table) Add(cells ...string) { t.AddStyled(cells, nil) }

// AddStyled appends a row with a style for the cells that need one ("" for none).
func (t *Table) AddStyled(cells, styles []string) {
	for i := range t.Cols {
		style := ""
		if i == 0 {
			style = AnsiBold
		}
		if i < len(styles) && styles[i] != "" {
			style = styles[i]
		}
		text := ""
		if i < len(cells) {
			text = textsafe.Line(cells[i])
		}
		t.Cols[i].Cells = append(t.Cols[i].Cells, text)
		t.Cols[i].Style = append(t.Cols[i].Style, style)
	}
}

func (t *Table) Print(w io.Writer) {
	if len(t.Cols) == 0 || len(t.Cols[0].Cells) == 0 {
		return
	}
	if IsTTY(w) {
		PrintCols(w, t.Cols, nil)
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	heads := make([]string, len(t.Cols))
	for i, c := range t.Cols {
		heads[i] = c.Head
	}
	fmt.Fprintln(tw, strings.Join(heads, "\t"))
	for r := range t.Cols[0].Cells {
		row := make([]string, len(t.Cols))
		for i, c := range t.Cols {
			row[i] = c.Cells[r]
		}
		fmt.Fprintln(tw, strings.Join(row, "\t"))
	}
	tw.Flush()
}
