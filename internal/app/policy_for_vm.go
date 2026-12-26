package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// PolicyForVM is the policy text that applying the file text to the VM
// host sends: the same bytes when the file already names host, else a copy
// with only the top-level name changed (policy.Rename, which may reformat
// the JSON). Peer names, listen sources, secrets and every other setting
// stay as written. A file that routes to host, or lets host in, cannot be
// made into host's policy: the VM would connect to itself.
func PolicyForVM(text []byte, host string) ([]byte, *policy.Policy, error) {
	p, err := policy.Parse(text)
	if err != nil {
		return nil, nil, err
	}
	if !policy.ValidName(host) {
		return nil, nil, fmt.Errorf("the hostname %s is not valid", term.Quote(host))
	}
	if p.Name == host {
		return bytes.Clone(text), p, nil
	}
	if self := selfRoute(p, host); self != "" {
		return nil, nil, fmt.Errorf("this policy would make %s connect to itself (%s). Choose another VM or edit a copy of the file", host, self)
	}
	out, err := policy.Rename(text, host)
	if err != nil {
		return nil, nil, err
	}
	q, err := policy.Parse(out)
	if err != nil {
		return nil, nil, err
	}
	return out, q, nil
}

// selfRoute names the rule of p that would point at host itself once p is
// host's policy, or "".
func selfRoute(p *policy.Policy, host string) string {
	for _, r := range p.Network.Routes {
		if r.To == host {
			return fmt.Sprintf("a route to %s, port %d", host, r.Port)
		}
	}
	for _, l := range p.Network.Listen {
		for _, f := range l.From {
			if f == host {
				return fmt.Sprintf("port %d open to %s", l.Port, host)
			}
		}
	}
	return ""
}

// VMPolicyText is the policy in force for the VM name, indented, as policy
// save writes it, and whether the VM is running. It refuses a policy that
// does not check or that names another VM.
func VMPolicyText(be Backend, name string) ([]byte, bool, error) {
	text, _, row, err := vmPolicy(be, name)
	return text, row.Running, err
}

// VMPolicy is the policy in force for the VM name, with the daemon's row for
// it. It has the checks of VMPolicyText.
func VMPolicy(be Backend, name string) (*policy.Policy, helperipc.VMPolicy, error) {
	_, p, row, err := vmPolicy(be, name)
	return p, row, err
}

func vmPolicy(be Backend, name string) ([]byte, *policy.Policy, helperipc.VMPolicy, error) {
	var none helperipc.VMPolicy
	r, err := be(helperipc.Request{Op: helperipc.OpPolicies, Name: name})
	if err == nil && r.Error != "" {
		err = errors.New(term.WithoutComponent(r.Error))
	}
	if err != nil {
		return nil, nil, none, errors.New("cannot read the policies of the VMs: " + term.ErrText(err))
	}
	var found *helperipc.VMPolicy
	for i := range r.Policies {
		if r.Policies[i].Name == name {
			found = &r.Policies[i]
		}
	}
	if found == nil {
		return nil, nil, none, &HintError{Msg: "there is no VM called " + term.Clean(name), Hint: "List the VMs: scuro ps -a"}
	}
	var text bytes.Buffer
	if err := json.Indent(&text, []byte(found.Text), "", "  "); err != nil {
		return nil, nil, none, fmt.Errorf("the policy of %s is not valid JSON: %s", name, term.ErrText(err))
	}
	text.WriteByte('\n')
	p, err := policy.Parse(text.Bytes())
	if err != nil {
		return nil, nil, none, fmt.Errorf("the policy of %s does not check: %s", name, term.ErrText(err))
	}
	if p.Name != name {
		return nil, nil, none, fmt.Errorf("the policy of %s has another name: %s", name, term.Clean(p.Name))
	}
	return text.Bytes(), p, *found, nil
}

// VMPolicyFile is VMPolicyText as a file to keep: its image.name names the
// image the VM boots, so scuro create -from the file makes the same VM. It
// also returns that image ("" when the VM list cannot be read).
func VMPolicyFile(be Backend, name string) (text []byte, image string, running bool, err error) {
	text, running, err = VMPolicyText(be, name)
	if err != nil {
		return nil, "", false, err
	}
	if l, lerr := be(helperipc.Request{Op: helperipc.OpList, All: true}); lerr == nil && l.Error == "" {
		if v, ok := VMOfName(l.VMs, name); ok {
			image = v.Image
		}
	}
	if image != "" {
		if text, err = policy.SetImageName(text, image); err != nil {
			return nil, "", false, fmt.Errorf("cannot name the image in the policy of %s: %s", name, term.ErrText(err))
		}
	}
	return text, image, running, nil
}
