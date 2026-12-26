package dashboard

import (
	"strings"
	"testing"
)

// The cursor stands after wide and combining characters, by cells.
func TestFieldCursorCountsCells(t *testing.T) {
	m := testModel()
	m.nativeCursor = true
	line, caret := m.fieldLine("Filter: ", "界界", 40)
	if caret != 1+textCells(line) || caret != 1+8+4 {
		t.Fatalf("wide: %q caret %d", line, caret)
	}
	if _, caret = m.fieldLine("Filter: ", "é", 40); caret != 1+8+1 {
		t.Fatalf("combining: caret %d", caret)
	}
	// A field longer than the window keeps its end, within the cells.
	line, _ = m.fieldLine("Filter: ", strings.Repeat("界", 30), 30)
	if textCells(line) > 30-2 {
		t.Fatalf("too wide: %d %q", textCells(line), line)
	}
	if got := string(clipRunes([]rune("界界界"), 4, false)); got != "界…" {
		t.Fatalf("clip: %q", got)
	}
}
