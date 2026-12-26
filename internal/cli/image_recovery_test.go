package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestImageReconcileRequiresOneImageAndSupportsHelp(t *testing.T) {
	for _, args := range [][]string{{"reconcile", "-h"}, {"reconcile"}, {"reconcile", "one", "two"}, {"reconcile", "../base"}, {"reconcile", "-force", "base"}} {
		var out, errout bytes.Buffer
		status := imagesCmd(args, &out, &errout)
		if len(args) > 1 && args[1] == "-h" {
			if status != 0 || !strings.Contains(out.String(), "image reconcile") || errout.Len() != 0 {
				t.Fatal(status, out.String(), errout.String())
			}
		} else if status != 2 || !strings.Contains(errout.String(), "Usage:") {
			t.Fatal(args, status, errout.String())
		}
	}
}
