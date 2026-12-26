package dashboard

import (
	"testing"

	"scuro/internal/helperipc"
)

// Only This VM and Only This Destination replace the filter before.
func TestRefusalFiltersReplaceEachOther(t *testing.T) {
	m := detailModel()
	m.details = map[string]*helperipc.VMDetail{"web": m.info}
	m.gotoSection(screenAccess, sectionIndex(screenAccess, "Refusals"))
	plainRender(m)
	press(m, "f")
	press(m, "\x1b[B\r") // Only This VM
	if m.refVM == "" || m.refDest != "" {
		t.Fatalf("VM: %q %q", m.refVM, m.refDest)
	}
	press(m, "f")
	press(m, "\x1b[B\x1b[B\r") // Only This Destination
	if m.refVM != "" || m.refDest == "" {
		t.Fatalf("destination: %q %q", m.refVM, m.refDest)
	}
}

// A refusal names the action and keeps the VM's name as it is.
func TestRefusalsKeepVMNames(t *testing.T) {
	m := testModel()
	press(m, "d") // web is running
	if want := "Remove needs a stopped VM. web is running"; m.status != want {
		t.Errorf("remove: %q, want %q", m.status, want)
	}
	m.say("web is gone", true)
	if m.status != "web is gone" {
		t.Errorf("a VM name was capitalised: %q", m.status)
	}
	m.say("something else", true)
	if m.status != "Something else" {
		t.Errorf("an ordinary message: %q", m.status)
	}
}
