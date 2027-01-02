package dashboard

import (
	"errors"
	"fmt"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// Clone, edit label and attest from the Machines screen. They are the same
// daemon requests as `scuro clone`, `scuro rename` and `scuro attest`.

const opAttest = "dashboard-attest"

// askClone asks for the label of a copy of v. The daemon suggests its
// hostname when the copy is saved.
func (m *dashModel) askClone(v helperipc.VMInfo) *app.DashAction {
	if !m.mayChange() {
		return nil
	}
	name := term.Clean(v.Name)
	m.askText("Label for the copy of "+name+":", m.vmBack(), func(label string) *app.DashAction {
		if label == "" {
			m.say("Cancelled", false)
			return nil
		}
		if err := policy.CheckLabel(label); err != nil {
			m.say("This label cannot be used: "+err.Error(), true)
			return nil
		}
		a := &app.DashAction{
			Req:  helperipc.Request{Op: helperipc.OpClone, Name: v.Name, Label: label},
			Busy: "cloning " + name, Done: "Cloned " + name + " as " + term.Quote(label),
			Tgt: app.Target{Name: v.Name, State: app.State(v), Pid: v.PID},
		}
		return m.chooseCloneProject(a)
	})
	return nil
}

// askLabel edits the label of v. The hostname, and so the address, the
// policy, storage and projects, stay as they are, in any state.
func (m *dashModel) askLabel(v helperipc.VMInfo) *app.DashAction {
	if !m.mayChange() {
		return nil
	}
	name := term.Clean(v.Name)
	current := v.Label
	if current == "" {
		current = v.Name
	}
	m.askText("Label for "+name+":", m.vmBack(), func(label string) *app.DashAction {
		switch err := policy.CheckLabel(label); {
		case label == "":
			m.say("Cancelled", false)
			return nil
		case err != nil:
			m.say("This label cannot be used: "+err.Error(), true)
			return nil
		case label == current:
			m.say("Nothing was changed", false)
			return nil
		}
		return m.start(&app.DashAction{
			Req:  helperipc.Request{Op: helperipc.OpLabel, Name: v.Name, Label: label, ExpectedDefinition: v.Definition},
			Busy: "changing the label of " + name, Done: "Changed the label of " + name + " to " + term.Quote(label),
			Tgt: app.Target{Name: v.Name, State: app.State(v), Pid: v.PID},
		})
	})
	m.text.buf = []rune(current)
	return nil
}

// vmMoreKey handles c, o, O, R, P, v and t on the selected VM. ok is false for any other key.
func (m *dashModel) vmMoreKey(r rune, v helperipc.VMInfo) (act *app.DashAction, ok bool) {
	name, st := term.Clean(v.Name), app.State(v)
	switch r {
	case 'c':
		return m.askClone(v), true
	case 'o':
		return m.openTerminal(v), true
	case 'O':
		return m.openShell(v), true
	case 'R':
		return m.askLabel(v), true
	case 'P':
		return m.applyFromVM(v, m.vmBack()), true
	case 'v':
		return m.openVMRules(v.Name), true
	case 't':
		switch {
		case st != helperipc.StateRunning:
			m.say(fmt.Sprintf("Attest needs a running VM. %s is %s", name, st), true)
		case v.NoAgent || v.TPM != "measured":
			m.say(name+" has no measured boot. There is nothing to attest", true)
		case !m.mayChange():
			// A quote makes the guest's TPM sign something: more than looking.
		default:
			return m.start(&app.DashAction{Req: helperipc.Request{Op: opAttest, Name: v.Name}, Local: true,
				Busy: "attesting " + name, Done: "Attested " + name,
				Tgt: app.Target{Name: v.Name, State: st, Pid: v.PID}}), true
		}
		return nil, true
	}
	return nil, false
}

// attestVerdict words the outcome of an attestation for the status line. The
// image comparison is not skipped: when it cannot be made, that is a failure.
func attestVerdict(name string, a *helperipc.Attestation, signed func(*helperipc.Attestation) (string, string, error)) (string, bool) {
	if a == nil {
		return "The daemon sent no result", false
	}
	if !a.Verified {
		return "Attestation of " + term.Clean(name) + " failed: " + term.Clean(a.Problem), false
	}
	problems := app.CheckEventOrder(a.Events)
	problems = append(problems, app.ImageProblems(a, signed)...)
	if len(problems) > 0 {
		return "Attestation of " + term.Clean(name) + " failed: " + term.Clean(problems[0]), false
	}
	return "Verified " + term.Clean(name) + ". The TPM quote is fresh and the image matches", true
}

// runAttest asks the daemon for the quote and checks it, as `scuro attest`.
func runAttest(be app.Backend, name string) (string, bool, error) {
	resp, err := be(helperipc.Request{Op: helperipc.OpAttest, Name: name})
	if err != nil {
		return "", false, err
	}
	if resp.Error != "" {
		return "", false, errors.New(resp.Error)
	}
	msg, ok := attestVerdict(name, resp.Attest, app.SignedBoot)
	return msg, ok, nil
}
