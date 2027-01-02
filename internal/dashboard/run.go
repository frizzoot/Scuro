package dashboard

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"scuro/internal/app"
	"scuro/internal/cli"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/strictjson"
	"scuro/internal/term"
)

var dashUsage = cli.SynopsisOf("dashboard")

func Cmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dashboard", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, dashUsage); cli.WriteFlags(stderr, fs) }
	every := fs.Int("interval", 0, "seconds between refreshes (1-60) for this session. Without it, the Settings screen sets the interval (2 by default)")
	ro := fs.Bool("read-only", os.Getenv("SCURO_DASHBOARD_READONLY") == "1", "view only: no starts, stops, secrets or other changes")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	given := false
	fs.Visit(func(f *flag.Flag) { given = given || f.Name == "interval" })
	if fs.NArg() != 0 || (given && (*every < 1 || *every > 60)) || (!given && *every != 0) {
		fmt.Fprint(stderr, dashUsage)
		return 2
	}
	out, ok := stdout.(*os.File)
	if !ok || !term.IsTTY(out) || !term.IsTTY(os.Stdin) {
		term.UIErr(stderr, "the dashboard needs an interactive terminal",
			"List the VMs: scuro ps -a",
			"Use a terminal over ssh: ssh -t HOST scuro dashboard")
		return 1
	}
	be := func(req helperipc.Request) (*helperipc.Response, error) { return daemon.Call(app.DaemonSocket, req) }
	if err := runDashboard(be, os.Stdin, out, time.Duration(*every)*time.Second, *ro); err != nil {
		term.UIErr(stderr, term.ErrText(err), "Use a terminal window, or over ssh: ssh -t HOST scuro dashboard")
		return 1
	}
	return 0
}

// runDashboard owns the terminal until the user quits. every and readOnly are
// what was asked for at start: they hold for the session. With every 0 and
// readOnly false the saved settings decide.
func runDashboard(be app.Backend, in, out *os.File, every time.Duration, readOnly bool) error {
	app.BusyQuiet.Store(true) // the dashboard shows activity itself
	defer app.BusyQuiet.Store(false)
	// From before the terminal changes until it is back, no signal ends this
	// process directly.
	resize, quit, unwatch := term.WatchSignals()
	defer unwatch()
	restore, err := term.MakeRaw(int(in.Fd()))
	if err != nil {
		return fmt.Errorf("cannot switch the terminal to raw mode: %w", err)
	}
	// Alternate screen, hidden cursor, no line wrap; undone on every way out.
	// On the way out the screen is also cleared before leaving it, so a
	// terminal that ignores the alternate screen does not keep the dashboard.
	writeAll(out, "\033[?1049h\033[?25l\033[?7l"+pasteOn)
	done := make(chan struct{})
	defer func() {
		term.FineBars.Store(false)
		writeAll(out, pasteOff+mouseOff+"\033[0m\033[2J\033[H\033[?7h\033[?25h\033[?1049l")
		restore()
	}()

	m := &dashModel{color: term.UseColor(out), now: time.Now(), roFixed: readOnly, everyFixed: every}
	defer m.in.wipe()
	setPath := dashSettingsPath()
	set, setErr := loadDashSettings(setPath)
	m.set = set
	if setPath != "" {
		m.saveSettings = func(s dashSettings) error {
			if strictjson.IsNewer(setErr) {
				return setErr // that version still uses the file
			}
			return saveDashSettings(setPath, s)
		}
	}
	m.depth, m.fine = termCaps(os.Getenv)
	term.FineBars.Store(m.fine)
	m.lastKey = time.Now()
	// The screen to open on. Its read is made once the loop can make calls.
	first := m.begin()
	if setErr != nil {
		m.say("Cannot use the saved settings ("+term.Clean(term.ErrText(setErr))+"). The defaults are in use", true)
	}
	m.hostName, _ = os.Hostname()
	m.admin = os.Geteuid() == 0
	if u, err := user.Current(); err == nil {
		m.userName = u.Username
	}
	m.w, m.h = term.TermSize(int(out.Fd()))

	keys := newKeyReader(in)
	// Finish our reader before restoring the terminal or returning its file to
	// the caller. Its raw-mode reads time out, and a blocked send observes done.
	defer func() { close(done); keys.stop() }()
	results := make(chan dashResult, 8)
	// send is for the goroutines below: it gives up when the dashboard ends.
	send := func(r dashResult) {
		select {
		case results <- r:
		case <-done:
		}
	}
	// own holds the results of what this loop did itself. It is the only one
	// that reads results, so it never sends there.
	var own []dashResult
	gate := newRefreshGate()
	var prev []string    // the rows on the terminal; nil when it must be drawn whole
	prevBase := ""       // the theme's base colours prev was drawn with
	var prevCur caretPos // where the cursor was left
	m.nativeCursor = true
	mouse := false // mouse reporting is on
	// handedBack is when a program that had the terminal gave it back.
	var handedBack time.Time
	call := func(a app.DashAction) {
		gate.stamp(&a)
		if m.readOnly && !readOnlyOps[a.Req.Op] {
			// Last line of defence, for daemon requests and local operations
			// alike: the model never asks for this.
			a.Local = true
			a.DiscardSecretValue()
			own = append(own, dashResult{act: a, resp: &helperipc.Response{}, err: errors.New("Read-only mode. Changes are disabled")})
			return
		}
		if a.Req.Op == opFirewallEdit || a.Req.Op == opPolicyEdit || a.Req.Op == opGPUHandoff || a.Req.Op == opConnect || a.Req.Op == opShell {
			// Needs the real terminal (a password prompt, an editor, an SSH
			// session, a shell): runs here, not beside the loop.
			resp := &helperipc.Response{}
			wait := a.Req.Op != opPolicyEdit && a.Req.Op != opConnect && a.Req.Op != opShell
			err := suspend(out, in, keys, &restore, wait, func() error {
				switch a.Req.Op {
				case opConnect:
					rc, err := runConnect(a.Req.Name, a.Argv[0])
					resp.Log = strconv.Itoa(rc)
					return err
				case opShell:
					rc, err := runShell(a.Req.Name, a.Argv[0])
					resp.Log = strconv.Itoa(rc)
					return err
				case opPolicyEdit:
					changed, err := runPolicyEdit(a.Argv[0])
					if err == nil && !changed {
						resp.Log = "unchanged"
					}
					return err
				case opGPUHandoff:
					return runGPUHandoff(a.Argv)
				}
				return runFirewallEdit(a.Argv)
			})
			prev = nil
			if mouse {
				writeAll(out, mouseOn)
			}
			// Ctrl-C while the terminal was handed off went to the child
			// (and to this process, which must not quit for it).
			handedBack = time.Now()
			own = append(own, dashResult{act: a, resp: resp, err: err})
			return
		}
		go func() {
			if a.Local {
				switch a.Req.Op {
				case opFirewallState:
					fw, err := app.LoadFirewall()
					send(dashResult{act: a, resp: &helperipc.Response{}, fw: fw, err: err})
				case opPeerList:
					ps, err := app.LoadPeers()
					send(dashResult{act: a, resp: &helperipc.Response{}, peers: ps, err: err})
				case opRoutePlan:
					r := dashResult{act: a, resp: &helperipc.Response{}}
					if e, ok := routeEditOf(a.Argv); ok {
						plan := app.PlanRoute(be, e)
						r.route = &plan
					} else {
						r.err = errors.New("Not a route")
					}
					send(r)
				case opRouteApply:
					send(runRouteApply(be, a))
				case opRemovalReview:
					rv := app.ReadRemovalReview(be, a.Req.Name)
					send(dashResult{act: a, resp: &helperipc.Response{}, removal: &rv})
				case opPolicyKeep:
					text, _, _, err := app.VMPolicyFile(be, a.Req.Name)
					path := ""
					if err == nil {
						path, err = runPolicyWrite([]string{a.Req.Name + ".json", string(text), ""})
					}
					send(dashResult{act: a, resp: &helperipc.Response{}, path: path, err: err})
				case helperipc.OpRemove:
					// Remove only the VM that was reviewed, as it was.
					rv := app.ReadRemovalReview(be, a.Req.Name)
					if !slices.Equal(reviewedRows(rv.Rows()), a.Argv) || rv.Definition != a.Req.ExpectedDefinition {
						send(dashResult{act: a, resp: &helperipc.Response{}, err: errors.New("The VM, its storage or its projects changed while the question was open. Nothing was removed. Press d to see the new review")})
						break
					}
					resp, err := be(a.Req)
					r := dashResult{act: a, resp: resp, err: err}
					if err == nil && resp.Error == "" {
						r.projectNames, r.projectIssues = app.AfterVMRemove(be, a.Req.Name)
						forgetProjectIndex()
					}
					send(r)
				case opPolicyScan:
					r := dashResult{act: a, resp: &helperipc.Response{}}
					dirs := app.PolicyDirs()
					r.pol, r.polIssues = app.ScanPolicyDirs(dirs)
					r.polFirst = app.PolicyPaths(r.pol, dirs)
					// After a policy change: the projects of the VM, checked again.
					r.projects = recheckProjects(be, a.Argv)
					resp, err := be(helperipc.Request{Op: helperipc.OpPolicies})
					switch {
					case err != nil:
						r.liveErr = err.Error()
					case resp.Error != "":
						r.liveErr = resp.Error
					default:
						r.live = resp.Policies
					}
					send(r)
				case opPolicyWrite:
					path, err := runPolicyWrite(a.Argv)
					send(dashResult{act: a, resp: &helperipc.Response{Log: path}, err: err})
				case opAttest:
					msg, ok, err := runAttest(be, a.Req.Name)
					send(dashResult{act: a, resp: &helperipc.Response{Log: msg}, ok: ok, err: err})
				case opForwardOpen:
					send(dashResult{act: a, resp: &helperipc.Response{}, err: runForwardOpen(a.Argv)})
				case opForwardStop:
					send(dashResult{act: a, resp: &helperipc.Response{}, err: runForwardStop(a.Argv[0])})
				case opNewVM, opNewVMStart:
					send(runNewVM(be, a))
				case opDetails:
					det, err := readDetails(be, a.Req.All)
					send(dashResult{act: a, resp: &helperipc.Response{}, det: det, err: err})
				case opProjectVMs, opProjectAdd, opProjectRemove, opProjectRename, opProjectChoices,
					opProjectAcceptPlan, opProjectAccept, opProjectConnect, opProjectDisconnect, helperipc.OpClone:
					send(runMembership(be, a))
				case opProjects, opProjectCreate:
					send(runProjectAction(be, a))
				case opProjectDelete:
					send(runProjectDelete(be, a))
				case opDoctor:
					send(dashResult{act: a, resp: &helperipc.Response{}, doc: readDoctor()})
				case opReport:
					rep, err := readInventory(be, !a.Poll)
					// The project index (names and members only, no checks)
					// comes with the report, so Home can show one project.
					projects, issues := cachedProjectIndex()
					if projects == nil {
						projects = []app.ProjectResult{} // read, and empty
					}
					send(dashResult{act: a, resp: &helperipc.Response{}, rep: rep, err: err, projects: projects, projectIssues: issues})
				case opHost:
					h := readHost(a.Argv, !a.Poll)
					h.Limits, h.LimitsErr = readHostLimits(be)
					send(dashResult{act: a, resp: &helperipc.Response{}, host: h})
				case opForwards:
					// The re-read after a forward opens or stops is marked local.
					f, err := app.ListForwards()
					send(dashResult{act: a, fwds: f, err: err})
				case opStorage:
					d, err := app.ReadStorage(be, !a.Poll)
					send(dashResult{act: a, resp: &helperipc.Response{}, stor: d, err: err})
				case opImageSign:
					send(dashResult{act: a, resp: &helperipc.Response{}, err: runImageSign(a.Argv[0])})
				case opImagePrune:
					send(dashResult{act: a, resp: &helperipc.Response{}, err: pruneImages(be, a.Argv)})
				case opVaultKeygen, opVaultBackup, opVaultRestore:
					resp, err := runVaultAction(a)
					send(dashResult{act: a, resp: resp, err: err})
				case opVaultVerify:
					resp, info, err := runVaultVerifyAction(a)
					send(dashResult{act: a, resp: resp, vaultVerify: info, err: err})
				default:
					send(dashResult{act: a, resp: &helperipc.Response{}, err: errors.New("Unknown operation")})
				}
				return
			}
			if a.Req.Op == opForwards {
				f, err := app.ListForwards()
				send(dashResult{act: a, fwds: f, err: err})
				return
			}
			if err := cloneHostname(be, &a); err != nil {
				send(dashResult{act: a, resp: &helperipc.Response{}, err: err})
				return
			}
			resp, err := be(a.Req)
			a.DiscardSecretValue()
			r := dashResult{act: a, resp: resp, err: err}
			if err == nil && resp.Error == "" {
				switch a.Req.Op {
				case helperipc.OpRemove:
					r.projectNames, r.projectIssues = app.AfterVMRemove(be, a.Req.Name)
					forgetProjectIndex()
				}
			}
			if a.Req.Op == helperipc.OpInfo {
				r.projects, r.projectIssues = cachedProjectIndex()
			}
			send(r)
		}()
	}
	every = m.refreshEvery()
	tick := time.NewTicker(every)
	defer tick.Stop()
	// The activity mark turns only while one is on screen (an action running,
	// a list loading); otherwise this ticker draws nothing.
	spin := time.NewTicker(app.SpinEvery)
	defer spin.Stop()
	// Live View reads its stream beside this loop, and its log more often than
	// the lists.
	live := newLiveReader(openLiveStream)
	defer live.follow("", "")
	liveLog := time.NewTicker(liveLogEvery)
	defer liveLog.Stop()
	terminal := newTerminalHost()
	defer terminal.close()
	var drawnAt time.Time
	// poll is a timer read: skipped while the last one of the same source is
	// still outstanding, so a slow daemon is not asked again and again.
	call0 := call
	poll := func(a app.DashAction) {
		if !gate.busy(a) && gate.due(a, time.Now()) {
			a.Poll = true
			call0(a)
		}
	}
	refresh := func() {
		for _, a := range m.pollActions() {
			poll(a)
		}
	}
	draw := func() {
		m.now = time.Now()
		if on := m.set.mouseOn(); on != mouse {
			mouse = on
			writeAll(out, map[bool]string{true: mouseOn, false: mouseOff}[on])
		}
		screen := m.render()
		m.drawn = strings.Split(screen, "\n")
		base := ""
		screen = m.themed(screen)
		if m.themeOn() {
			base = m.themeBase
			screen = strings.TrimPrefix(screen, base)
		}
		// Only the rows that changed are written, inside one synchronized
		// frame, so a redraw is small over a slow link and never flickers.
		rows := strings.Split(screen, "\n")
		if base != prevBase {
			// A new theme (or none): rows whose text is the same still
			// carry the old colours on the terminal, so draw all of them.
			prev, prevBase = nil, base
		}
		writeAll(out, frameWith(rows, prev, base, m.caret, prevCur))
		prev, prevCur, drawnAt = rows, m.caret, time.Now()
	}
	apply := func(r dashResult) {
		if !gate.accept(r.act) {
			return // an older answer than the one already shown
		}
		typing := m.terminalTyping()
		if a := m.result(r); a != nil {
			call(*a)
		}
		if typing && m.mode != modeInfo {
			m.deafUntil = time.Now().Add(deafFor)
		}
		if m.vmsMoved {
			m.vmsMoved = false
			call(app.DashAction{Req: helperipc.Request{Op: opForwards}})
			call(*m.hostAction())
		}
	}
	applyOwn := func() {
		for len(own) > 0 {
			r := own[0]
			own = own[1:]
			apply(r)
		}
	}
	refresh()
	if first != nil {
		call(*first)
	}
	applyOwn()
	draw()
	for !m.quit {
		select {
		case b, ok := <-keys.keys:
			if !ok {
				return nil
			}
			m.now = time.Now()
			if !m.inputBatch(b, call) {
				continue // the terminal in Live View shows what comes of it
			}
		case r := <-results:
			apply(r)
		case <-tick.C:
			m.checkIdle(time.Now())
			refresh()
		case <-spin.C:
			if !m.spinShown {
				continue
			}
			m.spin++
		case <-live.changed:
			if st, ok := live.status(); ok {
				if a := m.liveNews(st); a != nil {
					poll(*a)
				}
			}
		case <-liveLog.C:
			a := m.liveLogAction()
			if a == nil {
				continue
			}
			poll(*a)
			continue // its answer draws
		case a := <-terminal.opened:
			terminal.answer(m, a)
		case <-terminal.changed:
			if !terminal.due(drawnAt) {
				continue
			}
			m.terminalNews()
		case <-terminal.later.C:
			terminal.waiting = false
			m.terminalNews()
		case <-resize:
			m.w, m.h = term.TermSize(int(out.Fd()))
			writeAll(out, "\033[2J")
			prev = nil
		case sig := <-quit:
			if sig == syscall.SIGINT && time.Since(handedBack) < 2*time.Second {
				continue // the interrupt of a session the terminal was handed to
			}
			return nil
		}
		applyOwn()
		if d := m.refreshEvery(); d != every { // changed on the Settings screen
			every = d
			tick.Reset(d)
		}
		if name, instance := m.liveTarget(); name != live.name || instance != live.instance {
			live.follow(name, instance)
			if a := m.liveLogAction(); a != nil {
				poll(*a)
			}
		}
		if !m.quit {
			draw()
			terminal.follow(m.terminal)
		}
	}
	return nil
}

// deafFor is how long keys do nothing after a question came up by itself while
// the person typed in the terminal of Live View.
const deafFor = time.Second

// writeAll writes s to the terminal, retrying when the terminal is not ready
// (a non-blocking stdout shared with another process), so the sequence that
// puts the screen back is never dropped half way.
func writeAll(out *os.File, s string) {
	b := []byte(s)
	for tries := 0; len(b) > 0 && tries < 200; tries++ {
		n, err := out.Write(b)
		b = b[n:]
		if err != nil {
			if !errors.Is(err, syscall.EAGAIN) {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
}

// keyReader reads the keys. Another program can have the terminal in between:
// pause returns when no read is under way, so nothing typed for that program
// ends up here.
type keyReader struct {
	keys         chan []byte // closed when the terminal can no longer be read
	hold, resume chan struct{}
	done, ended  chan struct{}
}

func newKeyReader(in *os.File) *keyReader {
	k := &keyReader{keys: make(chan []byte), hold: make(chan struct{}), resume: make(chan struct{}), done: make(chan struct{}), ended: make(chan struct{})}
	go k.run(in)
	return k
}

func (k *keyReader) run(in *os.File) {
	defer close(k.ended)
	buf := make([]byte, 256)
	held := 0 // an unfinished escape sequence from the last read
	for {
		select {
		case <-k.done:
			return
		case <-k.hold:
			if !k.wait() {
				return
			}
			held = 0
		default:
		}
		n, err := term.ReadInput(in, buf[held:])
		var typed []byte
		if n > 0 {
			n += held
			held = pendingInput(buf[:n], n == len(buf))
			typed = bytes.Clone(buf[:n-held])
			copy(buf, buf[n-held:n])
		} else if held > 0 {
			// Nothing followed: it was typed, not part of a report.
			typed, held = bytes.Clone(buf[:held]), 0
		}
		if len(typed) > 0 {
			select {
			case k.keys <- typed:
			case <-k.done:
				return
			case <-k.hold: // typed before the other program ran, so dropped
				if !k.wait() {
					return
				}
				held = 0
			}
		}
		if err != nil {
			close(k.keys)
			return
		}
	}
}

func (k *keyReader) wait() bool {
	select {
	case <-k.resume:
		return true
	case <-k.done:
		return false
	}
}

func (k *keyReader) pause() {
	select {
	case k.hold <- struct{}{}:
	case <-k.ended:
	}
}

func (k *keyReader) unpause() {
	select {
	case k.resume <- struct{}{}:
	case <-k.ended:
	}
}

// stop returns when the reader has ended.
func (k *keyReader) stop() {
	close(k.done)
	<-k.ended
}

// suspend gives the terminal back to the shell while fn runs (a program that
// asks for a password), then takes it over again. The key reader is paused
// first so it does not swallow what is typed.
func suspend(out, in *os.File, keys *keyReader, restore *func(), wait bool, fn func() error) error {
	keys.pause()
	writeAll(out, pasteOff+mouseOff+"\033[0m\033[2J\033[H\033[?7h\033[?25h\033[?1049l")
	(*restore)()
	err := fn()
	if wait {
		fmt.Fprint(out, "\nPress Enter to return to the dashboard. ")
		var b [1]byte
		for {
			n, rerr := in.Read(b[:])
			if rerr != nil || (n == 1 && (b[0] == '\n' || b[0] == '\r')) {
				break
			}
		}
	}
	if r, rerr := term.MakeRaw(int(in.Fd())); rerr == nil {
		*restore = r
	}
	term.DropInput(int(in.Fd())) // typed for the other program, not for a screen here
	writeAll(out, "\033[?1049h\033[?25l\033[?7l"+pasteOn)
	keys.unpause()
	return err
}

// runFirewallEdit is `scuro firewall allow-host-port ...` and its siblings,
// run on the terminal.
func runFirewallEdit(argv []string) error {
	if len(argv) != 2 {
		return errors.New("The firewall was not changed")
	}
	if rc := cli.FirewallEditCmd(argv[0], argv[1:], os.Stdout, os.Stderr); rc != 0 {
		return errors.New("The firewall was not changed")
	}
	return nil
}

// begin applies the saved settings to a new model: the screen to open on,
// whose read it returns, and the section of the Machines list.
func (m *dashModel) begin() *app.DashAction {
	m.applySettings()
	var first *app.DashAction
	if g := m.set.startScreen(); g != screenMachines {
		first = m.gotoScreen(g)
	}
	m.listSec = listRunning // saved VMs that are stopped are one section away
	if m.set.StartSection == "all" {
		m.listSec = listAll
	}
	m.lastSec[screenMachines], m.machSec = machinesSection(m.listSec), true
	return first
}

// pollActions are the reads the dashboard makes on each timer tick: the VM
// list and controls always, and what the screen on show needs.
func (m *dashModel) pollActions() []app.DashAction {
	var out []app.DashAction
	add := func(a app.DashAction) { out = append(out, a) }
	add(app.DashAction{Req: helperipc.Request{Op: helperipc.OpControlStatus, All: m.controlAll}})
	add(app.DashAction{Req: helperipc.Request{Op: helperipc.OpList, All: m.wantAll()}})
	add(app.DashAction{Req: helperipc.Request{Op: opForwards}})
	add(*m.hostAction())
	if m.mode == modeInventory {
		add(*reportAction())
	}
	if a := m.scopeCheck(); a != nil && m.isHomeSection() {
		add(*a) // the selected project's own check, for Attention
	}
	if m.mode == modeView {
		if a := m.viewAction(m.viewSec); a.Req.Op != helperipc.OpList {
			add(*a)
		}
		if m.viewSec == viewNetActivity || m.viewSec == viewVMRules {
			add(app.DashAction{Req: helperipc.Request{Op: helperipc.OpNetwork}}) // routes, for what a blocked connection means
		}
		if m.viewSec == viewVMRules {
			add(app.DashAction{Req: helperipc.Request{Op: opDetails, All: m.wantAll()}, Local: true}) // network activity
		}
	}
	if m.mode == modeSecrets || m.mode == modeSecret || m.mode == modeInput {
		add(app.DashAction{Req: helperipc.Request{Op: helperipc.OpSecretListTyped}})
	}
	if m.mode == modePolicies || m.mode == modePolicy {
		add(app.DashAction{Req: helperipc.Request{Op: opPolicyScan}, Local: true})
	}
	if m.mode == modeStorage || m.mode == modeTypeConfirm {
		add(app.DashAction{Req: helperipc.Request{Op: opStorage}, Local: true})
	}
	if m.mode == modeVault {
		add(app.DashAction{Req: helperipc.Request{Op: helperipc.OpVaultShow, Name: m.vaultName}})
	}
	if m.mode == modeNet {
		add(app.DashAction{Req: helperipc.Request{Op: helperipc.OpNetwork}})
		add(app.DashAction{Req: helperipc.Request{Op: opFirewallState}, Local: true})
		if m.netSec == secPeers {
			add(app.DashAction{Req: helperipc.Request{Op: opPeerList}, Local: true})
		}
	}
	if a := m.liveLogAction(); a != nil {
		add(*a)
	}
	if m.mode == modeInfo && m.infoVM != "" {
		add(app.DashAction{Req: helperipc.Request{Op: helperipc.OpInfo, Name: m.infoVM}})
		if m.infoSec == detReach || m.infoSec == detLive {
			add(app.DashAction{Req: helperipc.Request{Op: helperipc.OpNetwork}}) // routes, joined from both ends
		}
	}
	if m.mode == modeLogs {
		add(app.DashAction{Req: helperipc.Request{Op: helperipc.OpLogs, Name: m.logsVM, Lines: m.logLines()}})
	}
	return out
}
