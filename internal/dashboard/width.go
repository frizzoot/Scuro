package dashboard

import "scuro/internal/textsafe"

// runeCells is the number of terminal cells r takes: 0, 1 or 2.
func runeCells(r rune) int { return textsafe.Cells(r) }

// textCells is the number of cells s takes.
func textCells(s string) int {
	n := 0
	for _, r := range s {
		n += runeCells(r)
	}
	return n
}

// runesCells is textCells for runes.
func runesCells(rs []rune) int {
	n := 0
	for _, r := range rs {
		n += runeCells(r)
	}
	return n
}

// headCells is the longest start of rs that fits in n cells.
func headCells(rs []rune, n int) []rune {
	used := 0
	for i, r := range rs {
		if used+runeCells(r) > n {
			return rs[:i]
		}
		used += runeCells(r)
	}
	return rs
}

// tailCells is the longest end of rs that fits in n cells.
func tailCells(rs []rune, n int) []rune {
	used := 0
	for i := len(rs) - 1; i >= 0; i-- {
		if used+runeCells(rs[i]) > n {
			return rs[i+1:]
		}
		used += runeCells(rs[i])
	}
	return rs
}
