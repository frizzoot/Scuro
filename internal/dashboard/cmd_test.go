package dashboard

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"
)

// The dashboard prints its own usage and flags. Like every other help screen,
// they fit 80 columns and name the command.
func TestUsageFitsEightyColumns(t *testing.T) {
	var out, errb bytes.Buffer
	if rc := Cmd([]string{"-h"}, &out, &errb); rc != 2 {
		t.Fatalf("-h returned %d, want the flag package's 2 (the scuro command answers -h itself)", rc)
	}
	text := errb.String()
	if !strings.Contains(text, "scuro dashboard") {
		t.Errorf("usage does not name the command:\n%s", text)
	}
	for _, line := range strings.Split(text, "\n") {
		if utf8.RuneCountInString(line) > 80 {
			t.Errorf("line over 80 columns: %q", line)
		}
	}
}

func TestUsageRejectsArguments(t *testing.T) {
	var out, errb bytes.Buffer
	if rc := Cmd([]string{"extra"}, &out, &errb); rc != 2 {
		t.Errorf("an argument returned %d, want 2", rc)
	}
	if !strings.Contains(errb.String(), "scuro dashboard") {
		t.Errorf("no usage after a bad call: %q", errb.String())
	}
}
