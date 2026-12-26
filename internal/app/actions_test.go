package app

import (
	"strings"
	"testing"
)

// TestChangeQuestionsHaveNoSuffix checks that only the front end adds [y/N].
func TestChangeQuestionsHaveNoSuffix(t *testing.T) {
	for _, c := range []Change{ChangeStop("a", false, 0), ChangeStop("a", true, 0), ChangeRestart("a", false, 0),
		ChangeRemoveVM("a"), ChangeRemoveImage("a"), ChangeRemoveVault("a", true), ChangeRemoveDisk("a"),
		ChangeRemoveSecret("a", []string{"b"})} {
		if c.Question == "" || strings.Contains(c.Question, "[y/N]") {
			t.Errorf("%s: question %q", c.Req.Op, c.Question)
		}
		if _, q := c.Dash(); !strings.HasSuffix(q, "? [y/N]") && !strings.HasSuffix(q, ". [y/N]") {
			t.Errorf("%s: dashboard prompt %q", c.Req.Op, q)
		}
	}
}
