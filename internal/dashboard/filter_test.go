package dashboard

import (
	"strings"
	"testing"
)

func TestFilterNarrowsMachines(t *testing.T) {
	m := testModel() // web running, gpu paused, old stopped
	press(m, "/")
	if m.mode != modeText {
		t.Fatalf("/ should ask for the filter: mode %v", m.mode)
	}
	press(m, "gp")
	press(m, "\r")
	if m.filter != "gp" || len(m.vms) != 1 || m.vms[0].Name != "gpu" {
		t.Fatalf("filter %q gives %d VMs", m.filter, len(m.vms))
	}
	if out := plainScreen(m); !strings.Contains(out, "Filter gp") {
		t.Errorf("the header does not show the filter:\n%s", out)
	}
	// The match is on state and image too, in any case.
	m.setFilter("STOPPED")
	if len(m.vms) != 1 || m.vms[0].Name != "old" {
		t.Errorf("state filter: %+v", m.vms)
	}
	m.setFilter("base")
	if len(m.vms) != 2 {
		t.Errorf("image filter: %d", len(m.vms))
	}
	// It works with the sections, and a refresh keeps it.
	m.setFilter("")
	m.filter = "base"
	m.listSec = listRunning
	m.setVMs(m.allVMs)
	if len(m.vms) != 1 || m.vms[0].Name != "web" {
		t.Errorf("filter with the Running section: %+v", m.vms)
	}
	// No match says so; Esc clears the filter.
	m.setFilter("nothing")
	if out := plainScreen(m); !strings.Contains(out, "No VMs match the filter") {
		t.Errorf("empty result:\n%s", out)
	}
	press(m, "\x1b")
	if m.filter != "" || len(m.vms) == 0 {
		t.Errorf("Esc did not clear the filter: %q %d", m.filter, len(m.vms))
	}
	// An empty text clears it too.
	m.setFilter("web")
	press(m, "/")
	press(m, "\r")
	if m.filter != "" {
		t.Errorf("empty filter text kept %q", m.filter)
	}
}
