package daemon

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteAlpha4(t *testing.T) {
	saved, err := OpenSaved(filepath.Join(os.Getenv("SCURO_ALPHA1"), "daemon"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	open := `{
  "version": 1,
  "name": "open",
  "image": { "min_tier": "native" },
  "resources": { "vcpus": 1, "memory_mib": 512 },
  "gpu": { "mode": "none" },
  "network": {
    "egress": [{ "host": "*", "ports": [443], "access": "full" }],
    "host_exec": true
  }
}
`
	if err := saved.Put(SavedVM{Name: "open", Image: "workbench", Policy: open, Owner: 1000, Saved: 1798000002}); err != nil {
		t.Fatal(err)
	}
}
