package cli

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestOtherSystems(t *testing.T) {
	was := onLinux
	t.Cleanup(func() { onLinux = was })
	onLinux = false
	policy := filepath.Join("..", "..", "images", "base", "policy.json")
	for _, args := range [][]string{{"version"}, {"help"}, {"help", "-all"}, {"ps", "-h"}, {"completion", "bash"}, {"policy", "check", policy}} {
		var out, errs bytes.Buffer
		if rc := run(args, &out, &errs); rc != 0 || out.Len() == 0 {
			t.Errorf("%v: exit %d, %s", args, rc, errs.String())
		}
	}
	for _, name := range topCommands() {
		args := []string{name, "x"}
		if !needsHost(args) {
			continue
		}
		var out, errs bytes.Buffer
		rc := dispatch(args, &out, &errs)
		if _, known := unknownAction(args, &bytes.Buffer{}); known {
			continue
		}
		if rc != 1 || out.Len() != 0 || !strings.Contains(errs.String(), "scuro "+name+" needs a Linux host") {
			t.Errorf("%s: exit %d, %q, %q", name, rc, out.String(), errs.String())
		}
	}
	for _, args := range [][]string{{"ps"}, {"policy", "apply", "x"}, {"policy", "show", "x"}, {"daemon"}, {"dashboard"}, {"build"}} {
		if !needsHost(args) {
			t.Errorf("%v runs without a host", args)
		}
	}
	// A program that asks what it can offer gets nothing that needs a host.
	var out bytes.Buffer
	if rc := run([]string{"version", "-json"}, &out, &out); rc != 0 {
		t.Fatal(out.String())
	}
	var v struct {
		Capabilities []string `json:"capabilities"`
	}
	if err := json.Unmarshal(out.Bytes(), &v); err != nil || v.Capabilities == nil || len(v.Capabilities) != 0 {
		t.Errorf("%s, %v", out.String(), err)
	}
}
