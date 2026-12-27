//go:build arm64

package cli

import (
	"bytes"
	"strings"
	"testing"
)

// These commands prepare things that no VM on an ARM computer can use, so they
// stop before they change anything. Help and the list of cards stay.
func TestNotOnARM(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"import", "disk.raw"}, "Error: An ARM computer cannot start an imported disk"},
		{[]string{"gpu", "setup", "-y"}, "Error: A VM on an ARM computer cannot have a GPU"},
		{[]string{"gpu", "take"}, "Error: A VM on an ARM computer cannot have a GPU"},
	} {
		var out, errb bytes.Buffer
		if rc := run(c.args, &out, &errb); rc != 1 || !strings.HasPrefix(errb.String(), c.want) || out.Len() != 0 {
			t.Errorf("%q: %d %q %q", c.args, rc, out.String(), errb.String())
		}
	}
	var out, errb bytes.Buffer
	if rc := run([]string{"gpu", "setup", "-h"}, &out, &errb); rc != 0 || out.Len() == 0 {
		t.Errorf("help: %d %q", rc, errb.String())
	}
}
