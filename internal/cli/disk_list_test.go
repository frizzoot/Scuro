package cli

import (
	"bytes"
	"strings"
	"testing"

	"scuro/internal/helperipc"
)

// The disk table prints no control character, whatever a reply carries.
func TestWriteDisksCleansText(t *testing.T) {
	osc := "\x1b]52;c;ZGVubmVk\x07"
	var out bytes.Buffer
	writeDisks(&out, []helperipc.DiskInfo{
		{Name: "box" + osc, Image: "img" + osc, Bytes: 1, OwnerUID: 0},
		{Name: "old" + osc, Unreadable: true},
	})
	if s := out.String(); strings.ContainsAny(s, "\x1b\x07") {
		t.Errorf("control characters printed: %q", s)
	}
}
