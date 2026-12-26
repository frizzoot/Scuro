package cli

import (
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestRenderGuide(t *testing.T) {
	md := "# Title\n\nSome **bold** text with `code` and a [link](other.md#x) and [site](https://scuro.io).\n\n" +
		"- one item\n  that continues\n\n```sh\nscuro ps\n```\n\n| A | B |\n|---|---|\n| `x` | y \\| z |\n\n[Only a link](other.md)\n"
	got := renderGuide(md, 80, false)
	for _, bad := range []string{"**", "`", "](", "|---", "```", "Only a link"} {
		if strings.Contains(got, bad) {
			t.Errorf("rendered guide still has %q:\n%s", bad, got)
		}
	}
	for _, want := range []string{"TITLE", "Some bold text with code and a link and site (https://scuro.io).", "• one item that continues", "      scuro ps", "y | z"} {
		if !strings.Contains(got, want) {
			t.Errorf("rendered guide lacks %q:\n%s", want, got)
		}
	}
}

func TestGuidesRenderWithinWidth(t *testing.T) {
	for _, g := range guideIndex.Guides() {
		data, err := os.ReadFile("../../" + g.File())
		if err != nil {
			t.Fatal(err)
		}
		inCode := false
		for _, l := range strings.Split(renderGuide(string(data), 80, false), "\n") {
			// Code is printed as written; a single long word cannot be broken.
			if strings.HasPrefix(l, "      ") && !strings.HasPrefix(strings.TrimSpace(l), "•") {
				inCode = true
			} else {
				inCode = false
			}
			if !inCode && utf8.RuneCountInString(l) > 80 && strings.Contains(strings.TrimSpace(l), " ") {
				t.Errorf("%s: line over 80 columns: %q", g.Name, l)
			}
		}
	}
}
