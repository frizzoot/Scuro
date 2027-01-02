package workload

import (
	"errors"
	"fmt"
	"path"
	"strings"
)

// ValidateWritablePaths applies equally to imported and hand-written signed
// workloads. No parent may hide agent control files, mounted devices or storage.
func ValidateWritablePaths(paths []string) error {
	if len(paths) > 16 {
		return errors.New("workload: at most 16 writable paths are allowed")
	}
	protected := []string{"/proc", "/sys", "/dev", "/run", "/tmp", "/scratch", "/vault", "/models", "/data", "/driver", "/etc/scuro", "/usr/lib/scuro"}
	for i, p := range paths {
		if !path.IsAbs(p) || p == "/" || path.Clean(p) != p || len(p) > 4096 || strings.ContainsRune(p, 0) {
			return fmt.Errorf("workload: writable path %q must be a clean absolute directory path below /", p)
		}
		overlaps := func(a, b string) bool { return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/") }
		for _, reserved := range protected {
			if overlaps(p, reserved) {
				return fmt.Errorf("workload: writable path %q overlaps protected path %q", p, reserved)
			}
		}
		for _, prev := range paths[:i] {
			if overlaps(p, prev) {
				return fmt.Errorf("workload: writable paths %q and %q overlap", prev, p)
			}
		}
	}
	return nil
}
