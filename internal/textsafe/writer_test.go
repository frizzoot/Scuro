package textsafe

import (
	"strings"
	"testing"
)

func TestWriterKeepsLinesAndCleansControls(t *testing.T) {
	var b strings.Builder
	w := NewWriter(&b)
	for _, part := range []string{"conv", "erting\x1b]0;title\x07\n", "line two\r", "\nlast é", "\xc3", "\xa9 end"} {
		if n, err := w.Write([]byte(part)); err != nil || n != len(part) {
			t.Fatalf("Write(%q) = %d, %v", part, n, err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	want := "converting?]0;title?\nline two?\nlast éé end"
	if b.String() != want {
		t.Fatalf("got %q, want %q", b.String(), want)
	}
}

func TestWriterBoundsAnUnbrokenLine(t *testing.T) {
	var b strings.Builder
	w := NewWriter(&b)
	long := strings.Repeat("a", maxPending) + "\xc3"
	w.Write([]byte(long))
	if b.Len() != maxPending {
		t.Fatalf("wrote %d bytes, want %d with the split character held back", b.Len(), maxPending)
	}
	w.Write([]byte("\xa9"))
	w.Flush()
	if !strings.HasSuffix(b.String(), "é") {
		t.Fatalf("split character lost: %q", b.String()[b.Len()-4:])
	}
}
