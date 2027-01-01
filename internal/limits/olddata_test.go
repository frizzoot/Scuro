package limits

import (
	"path/filepath"
	"testing"

	"scuro/internal/olddata"
)

func TestReadOldLimits(t *testing.T) {
	got, err := Load(filepath.Join(olddata.Alpha4.Dir(t, "etc"), "limits.json"), false)
	if want := (Limits{VCPUs: 12, MemoryMiB: 24576}); err != nil || got != want {
		t.Errorf("the limits are %+v (%v)", got, err)
	}
}
