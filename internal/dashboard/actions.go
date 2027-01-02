package dashboard

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"scuro/internal/app"
	"scuro/internal/cli"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// Three things the command line does that the dashboard did not: start a VM
// from a policy file (scuro create -from NAME -start), hand the GPU to VMs and back (scuro gpu
// take / give), and open a background forward (scuro forward -d). Each asks
// first and runs the same code as its command.

// Local operations, run by the loop.
const (
	opGPUHandoff  = "dashboard-gpu-handoff"  // gpu take / give (may ask for a password)
	opForwardOpen = "dashboard-forward-open" // open a background forward
)

// gpuHandoff asks to hand the selected card to VMs (take) or back to the
// desktop (give). It acts on the card whose row is selected, never on another.
func (m *dashModel) gpuHandoff(take bool) *app.DashAction {
	if m.stor == nil || !m.mayChange() {
		return nil
	}
	sel := m.stSel[stGPUs]
	if sel < 0 || sel >= len(m.stor.Cards) {
		m.say("No graphics card is selected", true)
		return nil
	}
	c := m.stor.Cards[sel]
	state, _, note := cardView(c)
	if take {
		if c.State != helperipc.CardHost && c.State != helperipc.CardUnbound {
			m.say(fmt.Sprintf("Take for VMs needs a card the host uses. %s is %s (%s)", c.Addr, state, term.Clean(note)), true)
			return nil
		}
		m.askStorage("Hand "+c.Addr+" to VMs? This stops the desktop, including the screen you may be looking at. This asks for your password. [y/N]",
			app.DashAction{Req: helperipc.Request{Op: opGPUHandoff}, Argv: []string{"start", c.Addr}, Local: true,
				Busy: "handing the GPU to VMs", Done: "The GPU is available for VMs"}, true)
		return nil
	}
	switch c.State {
	case helperipc.CardHeld:
		m.say(fmt.Sprintf("Give Back to Host needs a card that no VM uses. %s is in use by %s. Stop that VM first", c.Addr, term.Clean(c.Holder)), true)
		return nil
	case helperipc.CardHost, helperipc.CardUnbound, helperipc.CardQuarantined, helperipc.CardUnsupported:
		m.say(fmt.Sprintf("Give Back to Host needs a card that the host gave to VMs. %s is %s (%s)", c.Addr, state, term.Clean(note)), true)
		return nil
	}
	m.askStorage("Give "+c.Addr+" back to the host? If Take for VMs stopped the desktop, the desktop starts again. This asks for your password. [y/N]",
		app.DashAction{Req: helperipc.Request{Op: opGPUHandoff}, Argv: []string{"stop", c.Addr}, Local: true,
			Busy: "returning the GPU to the host", Done: "Returned the GPU to the host"}, false)
	return nil
}

// runGPUHandoff is `scuro gpu take` or `scuro gpu give`, run on the terminal.
func runGPUHandoff(argv []string) error {
	if len(argv) != 2 || (argv[0] != "start" && argv[0] != "stop") {
		return errors.New("The GPU was not changed")
	}
	addr, display := argv[1], false
	if !policy.ValidPCIAddr(addr) {
		return errors.New("The GPU was not changed")
	}
	if argv[0] == "start" {
		cards, err := app.HostCards()
		if err != nil {
			return fmt.Errorf("Cannot read the state of the selected GPU: %w", err)
		}
		c, err := app.ChooseCard(cards, addr)
		if err != nil {
			return err
		}
		display = len(c.Displays) > 0
	}
	if rc := app.GPUHandoff(argv[0], addr, os.Stdout, os.Stderr, display, false); rc != 0 {
		return errors.New("The GPU was not changed")
	}
	return nil
}

// fwdCand is a port that can be forwarded: a running VM's policy lets this
// machine reach it.
type fwdCand struct {
	Name string
	Port int
}

// forwardCandidates lists the ports the host may reach in running VMs, without
// those that already have a background forward.
func forwardCandidates(net []helperipc.VMNet, open []app.ForwardRow) []fwdCand {
	var out []fwdCand
	for _, v := range net {
		if !v.Running {
			continue
		}
		for _, l := range v.Listen {
			if !slices.Contains(l.From, "host") {
				continue
			}
			if slices.ContainsFunc(open, func(f app.ForwardRow) bool { return f.Name == v.Name && f.Port == strconv.Itoa(l.Port) }) {
				continue
			}
			out = append(out, fwdCand{v.Name, l.Port})
		}
	}
	return out
}

// forwardNew opens the list of ports that can be forwarded.
func (m *dashModel) forwardNew() *app.DashAction {
	if !m.mayChange() {
		return nil
	}
	m.fwdCands = forwardCandidates(m.net, m.fwds)
	m.fwdSel = 0
	m.mode = modeFwdPick
	return nil
}

func (m *dashModel) fwdPickKey(k dashKey) *app.DashAction {
	n := len(m.fwdCands)
	switch k.code {
	case keyTab, keyBackTab:
		return m.tab(k)
	case keyEsc:
		m.mode = modeNet
	case keyUp, keyDown, keyPgUp, keyPgDn, keyHome, keyEnd:
		moveSel(&m.fwdSel, n, k.code)
	case keyEnter:
		if m.fwdSel < 0 || m.fwdSel >= n {
			return nil
		}
		c := m.fwdCands[m.fwdSel]
		m.askNet(fmt.Sprintf("Open a forward to %s port %d on 127.0.0.1:%d? It needs the key made for this run. The list shows the key. [y/N]", term.Clean(c.Name), c.Port, c.Port),
			app.DashAction{Req: helperipc.Request{Op: opForwardOpen}, Argv: []string{c.Name, strconv.Itoa(c.Port)},
				Busy: "opening the forward", Done: "Opened the forward to " + term.Clean(c.Name) + " port " + strconv.Itoa(c.Port), Local: true})
	case keyRune:
		switch k.r {
		case 'q':
			m.mode = modeNet
		case 'c':
			if m.fwdSel < 0 || m.fwdSel >= n {
				return nil
			}
			c := m.fwdCands[m.fwdSel]
			target := fmt.Sprintf("%s:%d", term.Clean(c.Name), c.Port)
			return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpForwardCheck, Name: c.Name, Port: c.Port}, Busy: "checking " + target, Done: "Connected to " + target}
		case 'j':
			return m.fwdPickKey(dashKey{code: keyDown})
		case 'k':
			return m.fwdPickKey(dashKey{code: keyUp})
		case '?', 'h':
			m.openHelp(modeFwdPick)
		}
	}
	return nil
}

func (m *dashModel) fwdPickScreen(w, room int) []string {
	say := func(s, style string) []string { return []string{m.fit([]seg{{" " + s, style}}, w, false, "")} }
	if len(m.fwdCands) == 0 {
		return say("No running VM has a port that is not already forwarded", term.AnsiDim)
	}
	head := m.fit([]seg{{" c checks the service. Enter opens a key-protected local forward.", term.AnsiDim}}, w, false, "")
	cols := []tcol{{head: "VM", mid: true}, {head: "PORT", last: true}}
	var rows [][]tcell
	for _, c := range m.fwdCands {
		rows = append(rows, []tcell{{c.Name, term.AnsiBold}, {strconv.Itoa(c.Port), ""}})
	}
	return append([]string{head, ""}, m.table(cols, rows, m.fwdSel, w, room-2)...)
}

// runForwardOpen is `scuro forward -d NAME PORT`, with its messages kept.
func runForwardOpen(argv []string) error {
	if len(argv) != 2 {
		return errors.New("The forward was not opened")
	}
	port, err := strconv.Atoi(argv[1])
	if err != nil {
		return errors.New("The forward was not opened")
	}
	a, err := cli.ParseForward([]string{"-d", argv[0], argv[1]}, &bytes.Buffer{})
	if err != nil {
		return err
	}
	var out, errb bytes.Buffer
	if app.ForwardBackground(a, &out, &errb) != 0 {
		msg := strings.TrimSpace(strings.TrimPrefix(strings.SplitN(errb.String(), "\n", 2)[0], "Error:"))
		if msg == "" {
			msg = "Unknown reason"
		}
		return fmt.Errorf("The forward to port %d was not opened: %s", port, msg)
	}
	return nil
}
