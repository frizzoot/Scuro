package upgrade

import "testing"

func TestVersionLess(t *testing.T) {
	// Each version is older than the one after it.
	order := []string{"", "6.18", "6.18.9", "6.18.60", "6.18.60a", "6.18.60b", "6.19", "7"}
	for i, a := range order {
		for j, b := range order {
			if got := VersionLess(a, b); got != (i < j) {
				t.Errorf("VersionLess(%q, %q) = %v", a, b, got)
			}
		}
	}
	for _, same := range [][2]string{{"6.18", "6.18.0"}, {"6.18.60-scuro-cpu", "6.18.60-scuro-gpu"}, {"6.018", "6.18"}} {
		if VersionLess(same[0], same[1]) || VersionLess(same[1], same[0]) {
			t.Errorf("%q and %q are the same version", same[0], same[1])
		}
	}
}
