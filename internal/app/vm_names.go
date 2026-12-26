package app

import (
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// NewHostname is the hostname of a new VM: the one given with -hostname,
// checked, or the first free one the daemon suggests for the label.
func NewHostname(be Backend, label, given string) (string, error) {
	if err := policy.CheckLabel(label); err != nil {
		return "", &HintError{Msg: "The label " + term.Quote(label) + " cannot be used: " + term.ErrText(err)}
	}
	if given != "" {
		if !policy.ValidName(given) || given == policy.PeerHost {
			return "", &HintError{Msg: term.Quote(given) + " is not a valid hostname: 1-63 characters of a-z, 0-9 and '-', starting with a letter, and not host"}
		}
		return given, nil
	}
	resp, err := be(helperipc.Request{Op: helperipc.OpHostname, Label: label})
	if err != nil {
		return "", err
	}
	if resp.Error != "" {
		return "", &HintError{Msg: helperipc.PlainError(resp.Error), Hint: "Choose the hostname with -hostname HOSTNAME"}
	}
	return resp.Hostname, nil
}

// LabelAndHost shows a VM as "Label (hostname)", or as its hostname alone
// when the two are the same.
func LabelAndHost(label, name string) string {
	if label == "" || label == name {
		return name
	}
	return term.Clean(label) + " (" + name + ")"
}
