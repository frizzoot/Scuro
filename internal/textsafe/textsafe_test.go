package textsafe

import "testing"

func TestLine(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plain text", "plain text"},
		{"naïve café", "naïve café"},
		{"a\tb", "a b"},
		{"two\nlines", "two?lines"},
		{"carriage\rreturn", "carriage?return"},
		{"\x1b]0;title\x07x", "?]0;title?x"},
		{"\x1b[2K\x1b[1Aforged", "?[2K?[1Aforged"},
		{"\u009b31m", "?31m"}, // a UTF-8 C1 control (CSI)
		{"del\x7f", "del?"},
		{"left‮right", "left?right"}, // right-to-left override
		{"zero​width", "zero?width"},
		{"line sep", "line?sep"},
		{"bad\xffutf8", "bad�utf8"},
	}
	for _, c := range cases {
		if got := Line(c.in); got != c.want {
			t.Errorf("Line(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestStrip(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plain\ttext\r\nnext", "plain\ttext\nnext"},
		{"naïve café 日本語 ❤", "naïve café 日本語 ❤"},
		{"\x1b]52;c;eA==\x07x\u009b31m\x7f", "]52;c;eA==x31m"},
		{"a\U000E0001\U000E0069\U000E0067\U000E007Fb", "ab"},           // tag characters
		{"a\u202Eb\u2066c\u2069d\u200Be\uFEFFf\u00ADg", "abcdefg"},     // direction and zero width
		{"a\uFE01b\U000E0100c\u3164d\u115Fe\u034Ff\u2028g", "abcdefg"}, // variation selectors and fillers
		{"bad\xffutf8", "bad\uFFFDutf8"},
	}
	for _, c := range cases {
		if got := Strip(c.in); got != c.want {
			t.Errorf("Strip(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestText(t *testing.T) {
	if got := Text("a\nb\x1b[0m"); got != "a\nb?[0m" {
		t.Errorf("Text = %q", got)
	}
}
