package app

import (
	"errors"

	"scuro/internal/helperipc"
)

// Outcomes of a partial result. A step the daemon refused left the VM as
// the completed steps say. A step whose answer never came may or may not
// have happened: inspect before trying it again, and never clean up on a
// guess.
const (
	OutcomePartial = "partial"
	outcomeUnknown = "unknown"
)

// OutcomeUnknown is the outcome of BootDefinition when the start may or
// may not have happened.
const OutcomeUnknown = outcomeUnknown

// BootDefinition starts a VM that was just saved, as the definition the
// save returned: the daemon refuses if another definition holds the
// hostname now. The outcome is "" after a start of that definition,
// "partial" when the start was refused or never sent (the VM stays saved
// and stopped), and "unknown" when no answer came or the answer named
// another VM. scuro create and the dashboard's New VM both start this way.
func BootDefinition(be Backend, name, definition string) (*helperipc.Response, string, error) {
	if definition == "" {
		return nil, OutcomePartial, ErrNoDefinition
	}
	req := ChangeStartSaved(name).Req
	req.ExpectedDefinition = definition
	resp, err := be(req)
	switch {
	case err != nil:
		return nil, outcomeUnknown, err
	case resp.Error != "":
		return resp, OutcomePartial, errors.New(resp.Error)
	}
	if len(resp.VMs) != 1 || resp.VMs[0].Name != name || resp.VMs[0].Definition != definition || resp.VMs[0].Instance == "" {
		return resp, outcomeUnknown, errUnmatchedStart
	}
	return resp, "", nil
}

var (
	ErrNoDefinition   = errors.New("the daemon did not identify the saved VM. Nothing was started")
	errUnmatchedStart = errors.New("the started VM could not be matched to the saved one")
)

// SavedDefinition is the definition a save or a clone returned for name.
func SavedDefinition(resp *helperipc.Response, name string) string {
	if resp == nil || len(resp.VMs) != 1 || resp.VMs[0].Name != name {
		return ""
	}
	return resp.VMs[0].Definition
}
