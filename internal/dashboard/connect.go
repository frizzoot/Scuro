package dashboard

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"syscall"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// opConnect is an SSH session to one boot of a VM, in this terminal:
// a.Req.Name is the VM and a.Argv[0] the boot's instance ID. The dashboard
// gives the terminal to `scuro ssh -instance ID @NAME` and takes it back when
// the session ends, so the session is the same one the command line opens:
// the same wait, login name, host key checks and messages.
const opConnect = "dashboard-connect"

// connectTo opens an SSH session to the boot v names. A session asked for
// after a start names the boot that started, which the list may not show
// yet; the instance ID keeps it from reaching another boot.
func (m *dashModel) connectTo(v helperipc.VMInfo) *app.DashAction {
	name := term.Clean(v.Name)
	return m.start(&app.DashAction{Req: helperipc.Request{Op: opConnect, Name: v.Name}, Local: true,
		Argv: []string{v.Instance}, Busy: "connecting to " + name, Done: "SSH ended for " + name})
}

// openTerminal is o on Machines: Open Terminal on a running VM, Start and
// Connect on a stopped one. A paused VM is resumed first, on purpose.
func (m *dashModel) openTerminal(v helperipc.VMInfo) *app.DashAction {
	if t := m.retryOffer(); t != nil {
		// The message on screen offers a retry of one boot: o does only
		// that, and only while that boot still runs and is selected.
		m.offer = nil
		if v.Name != t.name || v.Instance != t.instance || app.State(v) != helperipc.StateRunning {
			m.say(term.Clean(t.name)+" changed since the failed login. Select the VM again", true)
			return nil
		}
	}
	name, st := term.Clean(v.Name), app.State(v)
	if app.PortsHidden(v) {
		m.say(name+" belongs to "+app.Dash(term.Clean(v.Owner))+". Only its owner or root can open a terminal on it", true)
		return nil
	}
	if sshPortFor(v.HostPorts) == 0 {
		m.say(name+" cannot take an SSH login. Its policy does not let this host reach SSH", true)
		return nil
	}
	switch st {
	case helperipc.StateRunning:
		if !sshClient() {
			m.say("Install the SSH client on this host to open a terminal on "+name, true)
			return nil
		}
		a := app.DashAction{Req: helperipc.Request{Op: opConnect, Name: v.Name}, Local: true, Argv: []string{v.Instance},
			Busy: "connecting to " + name, Done: "SSH ended for " + name, Tgt: app.Target{Name: v.Name, State: st, Pid: v.PID}}
		return m.start(&a)
	case helperipc.StateStopped:
		// A start for a login that cannot happen would leave the VM
		// running for nothing.
		if !sshClient() {
			m.say("Install the SSH client on this host, or choose Start to run "+name+" without logging in", true)
			return nil
		}
		// Start the definition the row shows, then log in to that boot.
		a, _ := app.ChangeStartSaved(v.Name).Dash()
		a.Req.ExpectedDefinition = v.Definition
		a.Tgt = app.Target{Name: v.Name, State: st, Pid: v.PID}
		a.Connect = true
		return m.start(&a)
	}
	m.say(fmt.Sprintf("Open Terminal needs a running or stopped VM. %s is %s. Resume it first", name, st), true)
	return nil
}

// connectLabel is the actions menu's name for o on v.
func connectLabel(v helperipc.VMInfo) string {
	if app.State(v) == helperipc.StateStopped {
		return "Start and Connect"
	}
	return "Open Terminal"
}

// runConnect runs the session as a child and returns its exit status. Ctrl-C
// reaches the child, which cancels a wait or passes it to the guest; the
// dashboard ignores it. After a failure the output stays on screen until
// Enter, so the reason can be read. Tests replace it.
var runConnect = func(name, instance string) (int, error) {
	self, err := os.Executable()
	if err != nil {
		return 0, err
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGQUIT)
	defer signal.Stop(signals)
	cmd := exec.Command(self, "ssh", "-instance", instance, "@"+name)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	rc := 0
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return 0, err
		}
		rc = exit.ExitCode()
		if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			rc = 128 + int(status.Signal())
		}
	}
	if rc != 0 && rc != 130 {
		fmt.Print("\nPress Enter to return to the dashboard. ")
		bufio.NewReader(os.Stdin).ReadString('\n')
	}
	return rc, nil
}

// connectRetry is a session that did not work, until the list read after
// it says whether the same boot can be tried again.
type connectRetry struct {
	name, instance, lead string
}

// retryOffer is a retry that the message on screen offers: the boot it is
// for, and the message, so the offer ends when the message changes.
type retryOffer struct {
	connectRetry
	status string
}

// retryOffer is the retry still offered on screen, or nil.
func (m *dashModel) retryOffer() *connectRetry {
	if m.offer == nil || m.status != m.offer.status {
		m.offer = nil
		return nil
	}
	return &m.offer.connectRetry
}

// connected reports how a session ended and returns to Machines, with the
// list read again: the session may have stopped the VM. After a failure,
// the next list decides what the message offers (see settleRetry), so a
// retry is never offered for a row other than the boot that was tried.
func (m *dashModel) connected(r dashResult) *app.DashAction {
	m.busy = ""
	name := term.Clean(r.act.Req.Name)
	rc := 0
	if r.resp != nil {
		rc, _ = strconv.Atoi(r.resp.Log)
	}
	m.retry, m.offer = nil, nil
	switch {
	case r.err != nil:
		m.say("Cannot start the SSH session to "+name+": "+term.Clean(r.err.Error()), true)
	case rc == 0:
		m.sayResult("SSH ended for "+name, false)
	case rc == 130:
		m.sayResult("Cancelled the connection to "+name+". Nothing was stopped", true)
	default:
		lead := fmt.Sprintf("SSH ended for %s with status %d. Nothing was stopped", name, rc)
		if rc == 255 {
			lead = "SSH could not connect to " + name + " or log in. Nothing was stopped"
		}
		m.sayResult(lead, true)
		if len(r.act.Argv) == 1 {
			m.retry = &connectRetry{name: r.act.Req.Name, instance: r.act.Argv[0], lead: lead}
		}
	}
	if m.mode != modeLaunch {
		m.mode = modeList
	}
	m.selectVM(r.act.Req.Name)
	return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpList, All: m.wantAll()}}
}

// settleRetry finishes the message of a session that did not work, once
// the list was read again (ok) or could not be read. It offers o only when
// the same boot still runs and is the selected row.
func (m *dashModel) settleRetry(ok bool) {
	t := m.retry
	m.retry = nil
	if t == nil {
		// A retry already offered is checked again at every list.
		if t = m.retryOffer(); t == nil {
			return
		}
	}
	m.offer = nil
	name := term.Clean(t.name)
	var v helperipc.VMInfo
	found := false
	for _, x := range m.allVMs {
		if x.Name == t.name {
			v, found = x, true
		}
	}
	switch {
	case !ok:
		m.say(t.lead+". The state of "+name+" is unknown", true)
	case !found || app.State(v) == helperipc.StateStopped:
		m.say(t.lead+". "+name+" stopped. Select it and press l to see its console log", true)
	case v.Instance != t.instance:
		m.say(t.lead+". "+name+" restarted or was replaced. Select it again", true)
	case app.State(v) != helperipc.StateRunning:
		m.say(fmt.Sprintf("%s. %s is %s", t.lead, name, app.State(v)), true)
	case m.selectVM(t.name):
		m.say(t.lead+". Press o to try again", true)
		m.offer = &retryOffer{connectRetry: *t, status: m.status}
	case m.filter != "":
		m.say(t.lead+". Clear the filter and select "+name+" to try again", true)
	default:
		m.say(t.lead+". Switch to All and select "+name+" to try again", true)
	}
}
