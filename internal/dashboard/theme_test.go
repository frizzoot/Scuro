package dashboard

import (
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/term"
)

func TestAllPalettesMeetContrastOnEverySurface(t *testing.T) {
	depths := []struct {
		name  string
		depth int
	}{
		{"truecolor", depthTrue},
		{"256color", depth256},
	}
	for _, p := range palettes {
		for _, d := range depths {
			ts := buildThemeSet(p, d.depth)
			for sr := surfaceRole(0); sr < numSurfaces; sr++ {
				st := ts.s[sr]
				bg := drawnColor(st.bg, d.depth)
				check := func(label string, c uint32) {
					t.Helper()
					got := contrast(drawnColor(c, d.depth), bg)
					if got < minContrast {
						t.Errorf("%s (%s) surface %d %s: contrast %.2f < %.1f (fg=%06x bg=%06x)",
							p.name, d.name, sr, label, got, minContrast, c, st.bg)
					}
				}
				check("fg", st.fg)
				check("accent", st.accent)
				check("muted", st.muted)
				check("success", st.success)
				check("warning", st.warning)
				check("danger", st.danger)
				for ci, c := range st.colors {
					check("ansi-"+string(rune('0'+ci/10))+string(rune('0'+ci%10)), c)
				}
			}
			// Selection tint must stay visually distinct from canvas at both depths.
			if drawnColor(ts.s[surfSelect].bg, d.depth) == drawnColor(ts.s[surfCanvas].bg, d.depth) {
				t.Errorf("%s (%s): selection background collapsed into canvas (%06x)", p.name, d.name, ts.s[surfSelect].bg)
			}
		}
	}
}

func TestThemedSelectionPreservesSemanticColorsAndAlignment(t *testing.T) {
	m := testModel()
	m.color = true
	m.depth = depthTrue
	m.fine = true
	m.w, m.h = 110, 20
	m.set.Theme = "Nord"
	m.setVMs([]helperipc.VMInfo{
		{Name: "web", Label: "W\u0065\u0301b \u4e2d\u6587", State: helperipc.StateRunning, Image: "debian", Health: "degraded", Started: 900, Channel: "secure", TPM: helperipc.TPMMeasured, EndToEnd: helperipc.EndToEndOn, Scratch: "encrypted", Stats: &helperipc.VMStats{CPUPercent: 82, MemUsedMiB: 1024, MemTotalMiB: 2048}},
		{Name: "api", Label: "API", State: helperipc.StateStopped, Image: "workbench"},
	})

	raw := m.render()
	themed := m.themed(raw)
	ts := m.activeTheme()
	selSt := ts.s[surfSelect]
	canvasSt := ts.s[surfCanvas]

	rows := strings.Split(strings.TrimPrefix(themed, canvasSt.base), "\n")
	selIdx, _, _ := selectionBlock(rows)
	if selIdx < 0 {
		t.Fatalf("selectionBlock did not find themed selected row")
	}
	selRow := rows[selIdx]

	// Selected row uses surfSelect background, never reverse video, and ends by restoring canvas.
	if strings.Contains(selRow, stRev) {
		t.Errorf("themed selected row should not use reverse video:\n%q", selRow)
	}
	if !strings.HasPrefix(selRow, selSt.base) {
		t.Errorf("themed selected row does not start with selection surface:\n%q", selRow)
	}
	if !strings.HasSuffix(selRow, term.AnsiOff+canvasSt.base) {
		t.Errorf("themed selected row does not restore canvas at boundary:\n%q", selRow)
	}
	// No canvas background gap inside the selected row (only allowed at the very end).
	inner := strings.TrimSuffix(selRow, term.AnsiOff+canvasSt.base)
	if strings.Contains(inner, canvasSt.bgCode) {
		t.Errorf("selected row has canvas-colored gap inside row:\n%q", inner)
	}
	// Semantic colors (green Running, red Degraded, yellow 82% CPU, cyan image) remain distinct on the selected row.
	greenFG := fgCodeFor(selSt.colors[10], depthTrue)
	redFG := fgCodeFor(selSt.colors[9], depthTrue)
	yellowFG := fgCodeFor(selSt.colors[11], depthTrue)
	if !strings.Contains(inner, greenFG) || !strings.Contains(inner, redFG) || !strings.Contains(inner, yellowFG) {
		t.Errorf("selected row lost distinct semantic foregrounds (want green %q, red %q, yellow %q):\n%q", greenFG, redFG, yellowFG, inner)
	}

	// Moving selection down must keep every column position identical (including wide & combining chars).
	plainSel0 := stripSGR(rows[selIdx])
	plainRow1 := stripSGR(rows[selIdx+1])
	if !strings.HasPrefix(plainSel0, "▎") || !strings.HasPrefix(plainRow1, " ") {
		t.Fatalf("unexpected gutter markers: row0=%q row1=%q", plainSel0[:4], plainRow1[:4])
	}
	m.sel = 1
	rows2 := strings.Split(strings.TrimPrefix(m.themed(m.render()), canvasSt.base), "\n")
	plainRow0After := stripSGR(rows2[selIdx])
	plainSel1After := stripSGR(rows2[selIdx+1])
	if plainSel0[len("▎"):] != plainRow0After[1:] {
		t.Errorf("row 0 shifted when deselected:\nbefore: %q\nafter:  %q", plainSel0[len("▎"):], plainRow0After[1:])
	}
	if plainRow1[1:] != plainSel1After[len("▎"):] {
		t.Errorf("row 1 shifted when selected:\nbefore: %q\nafter:  %q", plainRow1[1:], plainSel1After[len("▎"):])
	}
}

func TestThemePreviewCancelAndFallbacks(t *testing.T) {
	m := testModel()
	m.color = true
	m.depth = depthTrue
	m.fine = true
	m.set.Theme = "GitHub Light"
	before := m.themed(m.render())

	// Preview Dracula, then cancel: output must match original GitHub Light exactly.
	m.mode = modeMenu
	m.themeTry, m.themeHover = true, "Dracula"
	preview := m.themed(m.render())
	if preview == before {
		t.Fatal("theme preview did not change rendered screen")
	}
	m.mode = modeList
	m.themeTry = false
	after := m.themed(m.render())
	if after != before {
		t.Error("canceling theme preview left stale styling")
	}

	// Unthemed (Terminal palette), 16-color, Linux console (fine=false), and NO_COLOR keep reverse video + '>' gutter.
	cases := []struct {
		name  string
		color bool
		depth int
		fine  bool
		theme string
	}{
		{"terminal-palette", true, depthTrue, true, ""},
		{"16-color", true, depth16, false, "Nord"},
		{"no-color", false, depthTrue, false, "Nord"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := testModel()
			m.color, m.depth, m.fine, m.set.Theme = tc.color, tc.depth, tc.fine, tc.theme
			out := m.themed(m.render())
			if !strings.Contains(out, stRev) {
				t.Errorf("%s: expected reverse-video selection fallback", tc.name)
			}
			if strings.Contains(out, "\033[48;2;") || strings.Contains(out, "\033[48;5;") {
				t.Errorf("%s: unexpected 24-bit/256-color background in fallback mode", tc.name)
			}
			if !tc.fine && !strings.Contains(stripSGR(out), "\n>") {
				t.Errorf("%s: expected ASCII '>' selection marker when fine=false", tc.name)
			}
		})
	}
}

func TestThemedSurfaceSanitizesUntrustedControls(t *testing.T) {
	m := testModel()
	m.color = true
	m.depth = depthTrue
	m.set.Theme = "Catppuccin Mocha"
	m.setVMs([]helperipc.VMInfo{
		{Name: "bad", Label: "evil\x1b[31m\x1b]0;pwn\x07\nnext", State: helperipc.StateRunning, Image: "debian"},
	})
	out := m.themed(m.render())
	if strings.Contains(out, "\x1b]0;pwn") || strings.Contains(out, "\x07") {
		t.Errorf("untrusted control sequence escaped into themed output: %q", out)
	}
	if strings.Contains(stripSGR(out), "pwn\nnext") {
		t.Errorf("untrusted newline escaped into themed output")
	}
}

func stripSGR(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '\033' && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && s[j] != 'm' {
				j++
			}
			if j < len(s) {
				i = j + 1
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}
