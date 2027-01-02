package workload

import "testing"

func TestWritablePathBoundaries(t *testing.T) {
	for _, p := range []string{"/", "/etc", "/usr", "/run/x", "/var/../run/x", "relative", "/app/", "/scratch/x", "/etc/scuro/key", "/usr/lib/scuro"} {
		if err := ValidateWritablePaths([]string{p}); err == nil {
			t.Errorf("accepted %q", p)
		}
	}
	for _, paths := range [][]string{{"/app/data", "/app/data/sub"}, {"/var/lib/db", "/var/lib/db"}} {
		if err := ValidateWritablePaths(paths); err == nil {
			t.Errorf("accepted overlap: %v", paths)
		}
	}
	if err := ValidateWritablePaths([]string{"/var/lib/db", "/app/cache", "/etc/myapp"}); err != nil {
		t.Fatal(err)
	}
}
