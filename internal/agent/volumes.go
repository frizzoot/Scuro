package agent

import (
	"fmt"
	"strings"
)

// VolumeMount is one data volume the host attached.
type VolumeMount struct{ Name, Mount string }

// ParseVolumes reads scuro.volumes=NAME:MOUNT[,NAME:MOUNT] from the kernel
// command line. The host sets it, so it is checked again here: a volume can
// only ever land on a directory set aside for one.
func ParseVolumes(cmdline string) ([]VolumeMount, error) {
	var out []VolumeMount
	seen := map[string]bool{}
	for _, f := range strings.Fields(cmdline) {
		list, ok := strings.CutPrefix(f, "scuro.volumes=")
		if !ok {
			continue
		}
		for _, e := range strings.Split(list, ",") {
			name, mount, ok := strings.Cut(e, ":")
			if !ok || !validVolumeName(name) {
				return nil, fmt.Errorf("volumes: bad entry %q", e)
			}
			if mount != "/models" && mount != "/data" && mount != DriverMount {
				return nil, fmt.Errorf("volumes: %s: mount %q is not /models, /data or %s", name, mount, DriverMount)
			}
			if seen[mount] {
				return nil, fmt.Errorf("volumes: %s used twice", mount)
			}
			seen[mount] = true
			out = append(out, VolumeMount{name, mount})
		}
	}
	return out, nil
}

func validVolumeName(s string) bool {
	if s == "" || len(s) > 63 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}
