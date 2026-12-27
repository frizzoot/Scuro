package helperipc

import (
	"slices"
	"strings"
	"testing"
)

// A blocked start says which change blocks it and how to go on.
func TestHostChange(t *testing.T) {
	for _, c := range []struct {
		markers       []string
		change, setup string
	}{
		{nil, "", ""},
		{[]string{PackageMarker}, "run the same install again", "run the same install again"},
		{[]string{SourceMarker}, "the Scuro installer is not finished", "the Scuro installer is not finished"},
		{[]string{UnfinishedMarker}, "the last Scuro install did not finish", "the last Scuro install did not finish"},
		{[]string{PeerSetupMarker}, "peering setting", ""}, // the setup makes this marker itself
		{[]string{PeerSetupMarker, PackageMarker}, "package install", "package install"},
	} {
		marked := func(p string) bool { return slices.Contains(c.markers, p) }
		for _, got := range []struct {
			err  error
			want string
		}{{hostChange(marked), c.change}, {installRunning(marked), c.setup}} {
			if (got.err != nil) != (got.want != "") || got.err != nil && !strings.Contains(got.err.Error(), got.want) {
				t.Errorf("%v: got %v, want %q", c.markers, got.err, got.want)
			}
		}
	}
}
