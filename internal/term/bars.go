package term

import (
	"strings"
	"sync/atomic"
)

// FineBars makes usage bars end in an eighth-block character, so a bar of a
// few cells still shows small changes. Set while a dashboard runs on a
// terminal that can draw them; the command line keeps whole cells.
var FineBars atomic.Bool

var eighths = [...]string{"", "▏", "▎", "▍", "▌", "▋", "▊", "▉"}

// FineBar draws pct (0 to 100, others are taken as the nearest of them) as a bar of bw cells, to an eighth of a cell.
func FineBar(pct, bw int) string {
	pct, bw = min(max(pct, 0), 100), max(bw, 0)
	e := (pct*bw*8 + 50) / 100
	if pct > 0 && e == 0 && bw > 0 {
		e = 1 // any use shows
	}
	full, part := e/8, eighths[e%8]
	rest := bw - full
	if part != "" {
		rest--
	}
	return strings.Repeat("█", full) + part + strings.Repeat("░", rest)
}
