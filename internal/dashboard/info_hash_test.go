package dashboard

import (
	"testing"
)

func TestShortHash(t *testing.T) {
	full := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if got := shortHash(full); got != "sha256:0123456789ab" {
		t.Errorf("got %q", got)
	}
	if got := shortHash(""); got == "" {
		t.Error("an empty hash must show a dash, not nothing")
	}
}
