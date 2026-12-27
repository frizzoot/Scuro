package app

import (
	"strings"
	"testing"
)

func TestServiceHints(t *testing.T) {
	if got := serviceHints("6.18.71-generic"); len(got) != 1 {
		t.Error(got)
	}
	if got := serviceHints("6.18.58.1-microsoft-standard-WSL2"); len(got) != 2 || !strings.Contains(got[1], "wsl --terminate") {
		t.Error(got)
	}
}
