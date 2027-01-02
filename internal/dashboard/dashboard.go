package dashboard

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/firewall"
	"scuro/internal/helperipc"
	"scuro/internal/peer"
	"scuro/internal/proto"
	"scuro/internal/term"
)

// `scuro dashboard`: a live, keyboard-driven view of the VMs, drawn with ANSI
// escape codes on the terminal it runs in. No web server, no listening port,
// no dependencies: reach it from anywhere with `ssh -t HOST scuro dashboard`.
//
// Everything goes through the same daemon requests as the CLI commands, so the
// daemon's checks (VM owners, root) apply unchanged. The dashboard itself holds
// no extra privilege.
//
// Structure: one loop owns all state (dashModel). Keyboard input, timer ticks
// and finished daemon calls reach it as messages on channels; nothing else
// touches the model, so there are no locks.

// Keys the dashboard understands.
const (
	keyNone = iota
	keyRune
	keyUp
	keyDown
	keyPgUp
	keyPgDn
	keyHome
	keyEnd
	keyEnter
	keyEsc
	keyQuit // Ctrl-C or Ctrl-D
	keyTab
	keyBackTab
	keyBackspace
	keyLeft
	keyRight
	keyWheelUp
	keyWheelDown
	keyClick  // a press of the left mouse button at x, y
	keyPaste  // text pasted with the terminal's bracketed paste
	keySwitch // Ctrl-], between the terminal in Live View and its other keys
)

// opForwards is not a daemon request: it asks the loop to list this user's
// background forwards (systemd user units), which the daemon does not track.
const opForwards = "dashboard-forwards"

type dashResult struct {
	stor      *app.StorageData
	fw        *firewall.Settings
	peers     []peer.Peer
	pol       []app.PolFile
	polIssues []string // what the policy scan could not read
	polFirst  map[string]string
	live      []helperipc.VMPolicy
	act       app.DashAction
	resp      *helperipc.Response
	fwds      []app.ForwardRow
	host      *hostData
	rep       *app.ReportData
	det       vmDetails           // opDetails
	doc       []app.DoctorFinding // opDoctor
	ok        bool                // opAttest: the check passed
	err       error

	projects      []app.ProjectResult
	projectIssues []string
	base          string   // opProjectAcceptPlan: the change reviewed
	projectNames  []string // the projects that a rename or removal of a VM updated
	removal       *app.RemovalReview
	route         *app.RoutePlan // opRoutePlan
	path          string         // a project file or policy file that an action wrote
	liveErr       string         // opPolicyScan: why the VMs' policies could not be read

	// Save and Start (runNewVM): each step's outcome, and the VM it saved.
	steps       []recStep
	target      string
	vaultVerify *vaultVerifyInfo // opVaultVerify: structured verification details
}

// errNoReply marks an error after which the request may have been carried
// out: it was sent, and no answer came. The outcome is not known.
type errNoReply struct{ err error }

func (e errNoReply) Error() string { return e.err.Error() }
func (e errNoReply) Unwrap() error { return e.err }

// unanswered reports whether err came after the request may have reached
// the daemon. A connection that was never made, or a user the daemon does
// not serve, sent nothing.
func unanswered(err error) bool {
	var op *net.OpError
	var lost errNoReply
	switch {
	case errors.As(err, &lost):
		return true
	case errors.Is(err, daemon.ErrCLIUserDenied), errors.As(err, &op) && op.Op == "dial":
		return false
	}
	return true
}

type dashMode int

const (
	modeList dashMode = iota
	modeLogs
	modeHelp
	modeConfirm
	modeInfo
	modeNet         // the Network screen
	modePolicies    // the Policy Files section of the Access screen
	modePolicy      // one policy file
	modeSecrets     // the Secrets section of the Access screen
	modeSecret      // one secret's page
	modeInput       // typing a secret's name or value (hidden)
	modeStorage     // the Assets screen
	modeVault       // details of one persistent vault
	modeTypeConfirm // a question answered by typing a name
	modeFwdPick     // choosing the port of a new forward
	modeText        // typing a line of text
	modeMenu        // choosing from a short menu
	modeHost        // the Host screen
	modeInventory   // the Inventory section of the Home screen
	modeMessages    // the messages of this session
	modeLaunch      // the review of a new VM before it starts
	modeSettings    // the Settings screen
	modeView        // a view across kinds of things (dashboard_views.go)
)

type dashModel struct {
	// vmsMoved: the last VM list changed a VM's state, so forwards and the
	// host's VM use are read again now instead of at their next interval.
	vmsMoved bool
	// readAt is when each read last succeeded, by operation, so a section
	// whose data has grown old says so (sectionAge).
	readAt     map[string]time.Time
	control    *helperipc.ControlStatus
	controlErr string
	controlAll bool
	controlSel int
	setSec     int

	vms     []helperipc.VMInfo
	fwds    []app.ForwardRow
	fwdErr  string
	loaded  bool
	listErr string
	sel     int
	// listSec is the section of the Machines screen: listAll, listRunning or
	// listStopped. allVMs is the last list as the daemon sent it; vms is what
	// the section shows of it.
	listSec int
	// filter narrows the Machines list to the VMs whose name, image, state or
	// owner contains it (any case); "" shows all of the section.
	filter string
	// retry is a session that did not work, until the next list (connect.go).
	retry *connectRetry
	// offer is the retry that the message on screen offers (connect.go).
	offer  *retryOffer
	allVMs []helperipc.VMInfo
	// listFull: allVMs holds the saved VMs too, not only the running ones.
	listFull bool
	mode     dashMode
	logs     string
	logsVM   string
	info     *helperipc.VMDetail
	infoVM   string
	infoSec  int // section of the detail screen (detOverview ...)
	infoTop  int // scroll position of a section longer than the window
	// live is Live View. Its layout and the place of its divider stay for
	// the session.
	live                  liveView
	liveLayout, liveSplit int
	// terminal is the terminal in Live View, or nil (live_terminal.go).
	terminal *liveTerminal
	// deafUntil: the answer to an earlier action opened a question while the
	// person typed in the terminal, so the next keys were not for it.
	deafUntil time.Time
	// attests is the last attestation of each VM in this session.
	attests       map[string]attestNote
	projects      []app.ProjectResult
	projectIssues []string
	projectPath   string
	projectDetail *app.ProjectResult
	projectTop    int
	cloneAction   *app.DashAction
	cloneBack     dashMode
	vmProjects    []string

	// viewSec is the view showing in modeView; viewSel its selections.
	viewSec        int
	viewSel        [numViews]int
	details        map[string]*helperipc.VMDetail    // every running VM's details
	netAct         map[string]*helperipc.NetActivity // what each running VM did with sites
	netActOld      bool                              // the daemon does not know network activity
	detailsErr     string
	detailsMissing int
	doctor         []app.DoctorFinding // the checks of scuro doctor (Doctor)
	doctorErr      string
	doctorProblems bool // Doctor: show warnings and errors only
	infoErr        string
	confirm        *app.DashAction
	confirmDo      func() *app.DashAction // in place of confirm (askDo)
	prompt         string
	// promptDanger: the question is about something that cannot be undone
	// (shown in red).
	promptDanger bool
	status       string
	statusE      bool // an error or a warning: it stays longer and over the busy line
	statusRole   statusRole
	statusAt     time.Time
	// nativeCursor: the terminal's own cursor marks where text is typed
	// (the dashboard's terminal); without it (tests, plain output) a "_"
	// does. caret is where render put it in the last frame.
	nativeCursor bool
	caret        caretPos
	busy         string
	w, h         int
	now          time.Time
	color        bool
	quit         bool
	// monitor: the detail screen is drawn for a card's monitor (scuro
	// panel): titles as bars, a rule between columns, fewer columns.
	monitor bool

	// readOnly: the dashboard never changes anything (see mayChange).
	readOnly bool
	// admin: the dashboard runs as root, so Controls may cover the VMs of
	// every account. The daemon checks the same thing again.
	admin bool
	// Where confirm and help return to (the screen they were opened from).
	confirmBack, helpBack dashMode
	helpTop               int // rows the help is scrolled

	logOff  int    // lines scrolled back in the log view
	polWant string // path to select once the files are read again
	text    textState
	menu    menuState
	nv      nvForm   // the New VM screen's settings
	runBack dashMode // the screen New VM was opened from
	// The screen and the VM a removal review was asked for.
	removeBack dashMode
	removeTgt  app.Target
	fwdCands   []fwdCand
	fwdSel     int
	polFiles   []app.PolFile
	polLive    []helperipc.VMPolicy
	polLoaded  bool
	polErr     string
	// polVMErr says why the VMs' policies could not be read: the files
	// stay listed, and no VM can be chosen for them.
	polVMErr string
	// Apply to VM (policy_apply.go): the candidate being previewed or reviewed,
	// a counter that tells its preview from a late one, the live changes
	// whose save failed (by hostname), and the VM whose file choice waits
	// for the policy files to be read.
	polPrep      *polPrep
	polSeq       int
	polPending   map[string]polPending
	polChooseFor *polChoose
	polIssues    []string // what the last policy scan could not read
	// polFirst is the file that `scuro create -from NAME` uses for each VM that the
	// files name, found when the files were scanned (app.PolicyPaths).
	polFirst  map[string]string
	polSel    int
	polTop    int
	net       []helperipc.VMNet
	netLoaded bool
	netErr    string
	netSec    int
	netSel    [numNetSections]int
	routeShow int    // what Routes shows (f)
	routeVM   string // Routes shows only this VM's routes, when set
	// Network Activity shows only this VM's rows, this destination's, or what
	// was blocked or failed, when set.
	actVM, actDest    string
	actStopped        bool
	allowSeq          int    // names the newest preview of a read-only rule
	allowRow          netRow // event whose Allow Read-Only preview is open
	polEditedPath     string // path changed by $EDITOR, to offer Review for unambiguous VM
	polEditAfterWrite bool   // open newly copied personal policy in $EDITOR when opPolicyWrite succeeds
	fw                *firewall.Settings
	fwErr             error
	peers             []peer.Peer
	peersLoaded       bool
	peersErr          error

	stor        *app.StorageData
	stLoaded    bool
	stErr       string
	stSec       int
	stSel       [numStSections]int
	vaultName   string
	vaultDetail *helperipc.VaultInfo
	vaultErr    string
	vaultTop    int
	tc          typeConfirm

	secrets   []helperipc.TypedSecretInfo
	secLoaded bool
	secLocked bool // the store is sealed and could not be opened
	secErr    string
	secSel    int
	secWant   string // select a newly created secret after metadata refresh
	secTop    int
	in        secretEntry
	owners    map[int]string // uid -> user name, filled when first needed

	host    *hostData       // the last read of the host's hardware and load
	hostTop int             // lines the Host screen is scrolled
	rep     *app.ReportData // the last read of the inventory
	repErr  string
	repSel  int

	// Home's project selection (see home.go): the selected project, the
	// project index read with the report, and the way back from a jump.
	scope           homeScope
	homeIndex       []app.ProjectResult
	homeIndexIssues []string
	homeIndexRead   bool
	backStack       []homeOrigin
	// opened are projects opened by directory this session that the index
	// does not list, so they can be selected too; checks are the last
	// check of each project read this session, by path.
	// A bracketed paste being read (term.go): the text so far, whether it
	// grew too long to keep, and the text keyPaste takes.
	pasting, pasteLong bool
	paste, pasted      []byte

	opened    []app.ProjectResult
	checks    map[string]projectCheck
	scopeWait bool // the project list is open and waits for the index

	// The findings of the report in view (findings.go), the Attention view
	// chosen with f, and the resource a jump selects when its list arrives.
	found       findingSet
	attnView    int
	pendingJump *app.AttnItem

	// Activity (messages.go): the records of this session, the screen it
	// was opened from, and its selection, view and open record.
	msgs       []message
	msgBack    dashMode
	msgEvicted bool                // older records were let go
	nextRec    int                 // the id of the next record
	actSel     int                 // the selected record, in the view
	actSelID   int                 // the id of the selected record
	actFollow  bool                // the selection follows the newest record
	actView    int                 // the view chosen with f
	actDetail  int                 // the id of the record open, or 0
	actTop     int                 // lines the open record is scrolled
	actPage    int                 // lines of it the last drawing showed
	finishing  *dashResult         // the action whose result is being shown
	sample     map[string]vmSample // each VM's state in the last list read
	lastSec    [numScreens]int     // the section last shown on each screen
	// machSec: lastSec holds a choice for the Machines screen. Until then the
	// screen opens on the VM list, not on its first section (Inventory).
	machSec bool

	hostName, userName string // shown in the header
	// clock is the time the dashboard reads: time.Now when nil. The
	// website's demo (demo_test.go) draws at a fixed time.
	clock func() time.Time

	// busyAt is when the action named by busy began. spin is the frame of the
	// activity mark; spinShown says the last drawn screen showed one, so the
	// loop knows there is something to animate.
	busyAt    time.Time
	spin      int
	spinShown bool

	set    dashSettings // the Settings screen's choices
	setSel int
	// everyFixed and roFixed: the refresh interval and read-only mode were
	// given when the dashboard was started and hold for the session.
	everyFixed   time.Duration
	roFixed      bool
	saveSettings func(dashSettings) error // nil: settings last for the session
	// lastKey is when a key was last pressed; idleLocked says the idle lock
	// (Settings) has made the dashboard read-only until u is pressed.
	lastKey    time.Time
	idleLocked bool

	// The theme in use, prepared once (see themed), and the one being tried
	// while the Theme list is open.
	themeFor, themeBase string
	themeDepth          int // the depth themeRep was made for
	themeRep            *strings.Replacer
	themeCache          *themeSet
	themeTry            bool
	themeHover          string
	listAt              time.Time // when the VM list was last read

	// What the terminal can show (see termCaps): depth is how many colours a
	// theme may use, fine whether eighth blocks and braille can be drawn.
	depth int
	fine  bool

	// Clickable cell ranges recorded during the most recent render() so mouse
	// clicks match the exact layout the user saw (including counts and keycaps).
	tabHits   []hitSpan
	secHits   []hitSpan
	keyHits   []hitSpan
	dialogBox dialogBounds
	// drawn is the last screen as rendered, row by row, for mouse presses.
	drawn []string
	// overlayStart is the first row in drawn covered by a bottom overlay or
	// its divider (0 when none), so covered body rows are not clickable.
	overlayStart int
	// cpuHist and memHist are the host's last readings, for its graphs.
	cpuHist, memHist []int
}

func (m *dashModel) selected() (helperipc.VMInfo, bool) {
	if m.sel < 0 || m.sel >= len(m.vms) {
		return helperipc.VMInfo{}, false
	}
	return m.vms[m.sel], true
}

// startsWithVMName says whether the message begins with the name of a VM,
// which is data and keeps its case: "web is running", not "Web is running".
func (m *dashModel) startsWithVMName(s string) bool {
	word := s
	if i := strings.IndexAny(s, " :;,"); i >= 0 {
		word = s[:i]
	}
	if word == "" {
		return false
	}
	for _, v := range m.allVMs {
		if v.Name == word {
			return true
		}
	}
	return false
}

// statusRole is what a message on the bottom line means, so its colour
// tells the truth: a note is plain, only a finished action is green, a
// result that needs a look is yellow and a failure is red.
type statusRole int

const (
	roleInfo statusRole = iota
	roleDone
	roleWarn
	roleErr
)

// say shows a note (isErr false) or an error on the bottom line.
func (m *dashModel) say(s string, isErr bool) {
	role := roleInfo
	if isErr {
		role = roleErr
	}
	m.sayAs(s, role)
}

// sayResult shows the result of a finished action: green, or yellow when
// part of it needs a look (warn).
func (m *dashModel) sayResult(s string, warn bool) {
	role := roleDone
	if warn {
		role = roleWarn
	}
	m.sayAs(s, role)
}

func (m *dashModel) sayAs(s string, role statusRole) {
	isErr := role == roleErr
	if isErr {
		s = term.WithoutComponent(s)
	}
	if !m.startsWithVMName(s) {
		s = term.Sentence(s)
	}
	m.status, m.statusE, m.statusRole, m.statusAt = s, role >= roleWarn, role, m.clockNow()
	m.remember(m.status, role)
}

// statusStyle is the colour of the message on the bottom line.
func (m *dashModel) statusStyle() string {
	switch m.statusRole {
	case roleDone:
		return term.AnsiGreen
	case roleWarn:
		return term.AnsiYellow
	case roleErr:
		return term.AnsiRed
	}
	return ""
}

// Messages at the bottom fade by themselves: a result after a few seconds
// (Settings: Message time), an error after twice as long. Esc clears one at once.
func (m *dashModel) expireStatus() {
	if m.status == "" {
		return
	}
	ttl := m.set.messageTime()
	if m.statusE {
		ttl *= 2
	}
	if time.Since(m.statusAt) > ttl {
		m.status, m.statusE = "", false
	}
}

// The sections of the Machines screen.
const (
	listAll = iota
	listRunning
	listStopped
)

// wantAll: the section shows VMs that are stopped, or the Projects section
// shows the state of every member, so the list request asks for the saved
// ones too.
func (m *dashModel) wantAll() bool {
	return m.listSec != listRunning || m.liveShown() || m.viewSec == viewProjects && (m.mode == modeView || m.mode == modeMenu || m.mode == modeText)
}

// visible is what the current section shows of a list from the daemon.
func (m *dashModel) visible(vms []helperipc.VMInfo) []helperipc.VMInfo {
	if m.listSec == listAll && m.filter == "" {
		return vms
	}
	var out []helperipc.VMInfo
	live := ""
	if m.liveShown() {
		live = m.infoVM // listed also when it stops, so its keys keep working
	}
	for _, v := range vms {
		if v.Name == live {
			out = append(out, v)
			continue
		}
		if m.listSec != listAll && (app.State(v) == helperipc.StateStopped) != (m.listSec == listStopped) {
			continue
		}
		if m.matches(v) {
			out = append(out, v)
		}
	}
	return out
}

// matches says whether VM v passes the filter.
func (m *dashModel) matches(v helperipc.VMInfo) bool {
	if m.filter == "" {
		return true
	}
	want := strings.ToLower(m.filter)
	for _, f := range []string{v.Name, v.Label, v.Image, app.State(v), v.Owner} {
		if strings.Contains(strings.ToLower(f), want) {
			return true
		}
	}
	return false
}

// askFilter asks for the text to filter the Machines list by. An empty text
// clears the filter.
func (m *dashModel) askFilter() *app.DashAction {
	m.askText("Filter by label, hostname, image, state or owner:", modeList, func(s string) *app.DashAction {
		m.setFilter(s)
		return nil
	})
	return nil
}

// setFilter applies a filter to the list already loaded.
func (m *dashModel) setFilter(s string) {
	m.filter = s
	if m.loaded {
		m.setVMs(m.allVMs)
	}
	if s == "" {
		m.say("Cleared the filter", false)
	}
}

// setVMs replaces the list, keeping the selection on the same VM by name.
func (m *dashModel) setVMs(vms []helperipc.VMInfo) {
	var keep string
	if v, ok := m.selected(); ok {
		keep = v.Name
	}
	if m.loaded && vmStatesDiffer(m.allVMs, vms) {
		m.vmsMoved = true // forwards and host use follow at once (see refresh)
	}
	m.allVMs = vms
	vms = m.sortVMs(m.visible(vms))
	m.noteChanges(m.vms, vms)
	m.vms, m.loaded, m.listErr, m.listAt = vms, true, "", m.clockNow()
	m.sel, _ = reselect(keysOf(vms, func(v helperipc.VMInfo) string { return v.Name }), keep, m.sel)
}

// vmStatesDiffer reports whether a VM appeared, went or changed state.
func vmStatesDiffer(old, now []helperipc.VMInfo) bool {
	if len(old) != len(now) {
		return true
	}
	was := make(map[string]string, len(old))
	for _, v := range old {
		was[v.Name] = v.State
	}
	for _, v := range now {
		if s, ok := was[v.Name]; !ok || s != v.State {
			return true
		}
	}
	return false
}

// noteChanges shows state changes between two VM lists ("web: running →
// stopped") in the status line. It never replaces a message already showing, so
// the result of an action and any error stay readable.
func (m *dashModel) noteChanges(old, now []helperipc.VMInfo) {
	if !m.loaded || m.status != "" {
		return
	}
	was := map[string]string{}
	for _, v := range old {
		was[v.Name] = v.State
	}
	var ch []string
	for _, v := range now {
		if prev, ok := was[v.Name]; ok && prev != "" && v.State != "" && prev != v.State {
			ch = append(ch, term.Clean(v.Name)+": "+prev+" → "+v.State)
		}
	}
	if len(ch) > 3 {
		ch = append(ch[:3], fmt.Sprintf("%d more", len(ch)-3))
	}
	if len(ch) > 0 {
		// Set directly: say() would capitalize a VM name.
		m.status, m.statusE, m.statusRole, m.statusAt = strings.Join(ch, "; "), false, roleInfo, m.clockNow()
	}
}

// globalKey handles the keys every screen page shares: Tab and Shift+Tab
// (sections), Esc (clears the status line), q (quit), 1-8 and ! (screens) and ?/h
// (help for the page showing). j and k come back as Down and Up for the page
// to move its selection, so the page keeps its own scrolling. The page key
// handlers call it first and handle only their own keys.
func (m *dashModel) globalKey(k dashKey) (dashKey, bool, *app.DashAction) {
	switch k.code {
	case keyTab, keyBackTab:
		return k, true, m.tab(k)
	case keyEsc:
		m.status = ""
		return k, true, nil
	case keyRune:
		switch {
		case k.r == 'q':
			m.quit = true
			return k, true, nil
		case isScreenKey(k.r):
			return k, true, m.gotoKey(k.r)
		case k.r == 'j':
			return dashKey{code: keyDown}, false, nil
		case k.r == 'k':
			return dashKey{code: keyUp}, false, nil
		case k.r == '?' || k.r == 'h':
			m.openHelp(m.mode)
			return k, true, nil
		case k.r == 'm':
			m.openMessages()
			return k, true, nil
		}
	}
	return k, false, nil
}

// pageGlobalKey gives the pages that are not screens (the console log, a vault,
// a secret, a policy) the keys that work on every screen: Tab, 1 to 7, ! and
// m. It reports whether the key was one of them. A page that takes typed
// text never calls it.
func (m *dashModel) pageGlobalKey(k dashKey) (*app.DashAction, bool) {
	switch k.code {
	case keyTab, keyBackTab:
		return m.tab(k), true
	case keyRune:
		switch {
		case isScreenKey(k.r) || k.r == '!':
			return m.gotoKey(k.r), true
		case k.r == 'm':
			m.openMessages()
			return nil, true
		}
	}
	return nil, false
}

// key handles one key press and returns a daemon call to make, if any.
func (m *dashModel) key(k dashKey) *app.DashAction {
	if m.terminalRuns() && m.liveShown() {
		return m.keyBesideTerminal(k)
	}
	return m.press(k)
}

func (m *dashModel) press(k dashKey) *app.DashAction {
	if k.code == keyQuit {
		m.in.wipe()
		m.quit = true
		return nil
	}
	m.lastKey = m.clockNow()
	m.pendingJump = nil // a key before the list arrives keeps the user's place
	if t := m.terminal; t != nil {
		again := t.switched
		t.switched = false
		if k.code == keySwitch {
			m.switchTerminal(again)
			return nil
		}
	}
	if k.code == keyPaste {
		return m.pasteKey(k)
	}
	if k.code == keyWheelUp || k.code == keyWheelDown || k.code == keyClick {
		return m.mouseKey(k)
	}
	if m.idleLocked && k.code == keyRune && k.r == 'u' && (isScreenMode(m.mode) || m.mode == modeInfo || m.mode == modeLogs) {
		m.unlock()
		return nil
	}
	switch m.mode {
	case modeLogs, modeVault, modeSecret, modePolicy:
		if a, ok := m.pageGlobalKey(k); ok {
			return a
		}
	}
	if k.code == keyEsc && len(m.backStack) > 0 && m.atSectionRoot() {
		return m.goBack()
	}
	if isScreenMode(m.mode) {
		switch {
		case k.code == keyLeft || (k.code == keyRune && k.r == '['):
			m.dropBack()
			return m.stepSection(-1)
		case k.code == keyRight || (k.code == keyRune && k.r == ']'):
			m.dropBack()
			return m.stepSection(1)
		}
	}
	switch m.mode {
	case modeInput:
		return m.inputKey(k)
	case modeSecrets:
		return m.secretsKey(k)
	case modeSecret:
		return m.secretKey(k)
	case modeConfirm:
		yes := k.code == keyRune && (k.r == 'y' || k.r == 'Y')
		if _, fits := m.questionLines(); yes && !fits {
			return nil
		}
		act, do := m.confirm, m.confirmDo
		m.mode, m.confirm, m.confirmDo, m.confirmBack = m.confirmBack, nil, nil, modeList
		switch {
		case yes && act != nil:
			return m.start(act)
		case yes && do != nil:
			return do()
		}
		m.say("Cancelled", false)
		return nil
	case modeHelp:
		return m.helpKey(k)
	case modeNet:
		return m.netKey(k)
	case modePolicies:
		return m.policiesKey(k)
	case modePolicy:
		return m.policyKey(k)
	case modeStorage:
		return m.stKey(k)
	case modeVault:
		return m.vaultKey(k)
	case modeHost:
		return m.hostKey(k)
	case modeInventory:
		return m.inventoryKey(k)
	case modeMessages:
		return m.messagesKey(k)
	case modeSettings:
		return m.settingsKey(k)
	case modeView:
		return m.viewKey(k)
	case modeTypeConfirm:
		return m.typeKey(k)
	case modeFwdPick:
		return m.fwdPickKey(k)
	case modeLaunch:
		return m.newVMKey(k)
	case modeText:
		return m.textKey(k)
	case modeMenu:
		return m.menuKey(k)
	case modeInfo:
		return m.infoKey(k)
	case modeLogs:
		return m.logsKey(k)
	}
	switch k.code {
	case keyTab, keyBackTab:
		return m.tab(k)
	case keyUp, keyDown, keyPgUp, keyPgDn, keyHome, keyEnd:
		moveSel(&m.sel, len(m.vms), k.code)
	case keyEsc:
		if m.filter != "" {
			m.setFilter("")
			break
		}
		m.status = ""
	case keyEnter:
		return m.primary()
	case keyRune:
		return m.rune(k.r)
	}
	return nil
}

func (m *dashModel) start(a *app.DashAction) *app.DashAction {
	if !m.mayChange() {
		return nil
	}
	if m.busy != "" {
		m.say("Wait for the current action to finish: "+term.Sentence(m.busy), true)
		return nil
	}
	if why := a.Tgt.Stale(m.vms); why != "" {
		m.say("Nothing was done. "+why, true)
		return nil
	}
	m.busy, m.busyAt = a.Busy, m.clockNow()
	m.say(a.Busy+"...", false)
	return a
}

// primary is Enter: the details of the selected VM. Starting, stopping and the
// rest are in the actions menu (a) and on their own keys.
func (m *dashModel) primary() *app.DashAction {
	m.infoSec, m.infoTop = detOverview, 0
	return m.openInfo()
}

func (m *dashModel) rune(r rune) *app.DashAction {
	if r == 'q' {
		m.quit = true
		return nil
	}
	switch r {
	case '?', 'h':
		back := modeList
		if m.mode == modeInfo || m.mode == modeLogs {
			back = m.mode // the help of a VM's details, and back to them
		}
		m.openHelp(back)
		return nil
	case '1', '2', '3', '4', '5', '6', '7', '!':
		return m.gotoKey(r)
	case 'a':
		return m.openActions()
	case 'i':
		return m.primary()
	case 'n':
		return m.newVM()
	case '/':
		return m.askFilter()
	case 'm':
		m.openMessages()
		return nil
	case 'j':
		return m.key(dashKey{code: keyDown})
	case 'k':
		return m.key(dashKey{code: keyUp})
	}
	if r == 'f' {
		return m.gotoSection(screenNetwork, 2) // Forwards: needs no VM
	}
	v, ok := m.selected()
	if !ok {
		m.say("No VM selected", true)
		return nil
	}
	name, st := term.Clean(v.Name), app.State(v)
	if r == 'l' {
		m.mode, m.logsVM, m.logs, m.logOff = modeLogs, v.Name, "", 0
		return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpLogs, Name: v.Name, Lines: m.logLines()}}
	}
	if r == 'w' {
		return m.openLive()
	}
	if a, handled := m.vmMoreKey(r, v); handled {
		return a
	}
	act, ok := vmActionFor(r)
	if !ok {
		return nil
	}
	if !act.fits(st) {
		m.say(fmt.Sprintf("%s needs a %s VM. %s is %s", act.label, act.needs, name, st), true)
		return nil
	}
	if act.key == 'd' {
		return m.reviewRemoval(v) // asked with what goes and what stays
	}
	a, question := act.build(v, name)
	a.Tgt = app.Target{Name: v.Name, State: st, Pid: v.PID}
	if act.level == confirmNone {
		return m.start(&a)
	}
	if !m.mayChange() {
		return nil
	}
	m.confirm, m.prompt, m.confirmBack = &a, question, m.vmBack()
	m.mode = modeConfirm
	m.promptDanger = act.level == confirmDanger
	return nil
}

// openInfo switches to the detail screen of the selected VM and asks the
// daemon for its policy.
func (m *dashModel) openInfo() *app.DashAction {
	v, ok := m.selected()
	if !ok {
		m.mode = modeList
		m.say("No VM selected", true)
		return nil
	}
	m.mode = modeInfo
	if m.infoVM != v.Name {
		m.info, m.infoErr, m.vmProjects = nil, "", nil
	}
	m.infoVM = v.Name
	return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpInfo, Name: v.Name}}
}

// logLines is how many lines of the console to ask for: a screenful, plus
// what the person has scrolled back.
func (m *dashModel) logLines() int {
	return min(max(m.h-4, 5)+m.logOff, helperipc.MaxLogLines)
}

// logScroll moves the log view back (positive) or forward (negative).
func (m *dashModel) logScroll(by int) {
	m.logOff = min(max(m.logOff+by, 0), max(helperipc.MaxLogLines-max(m.h-4, 5), 0))
}

// result applies a finished daemon call.
func (m *dashModel) clockNow() time.Time {
	if m.clock != nil {
		return m.clock()
	}
	return time.Now()
}

func (m *dashModel) result(r dashResult) (next *app.DashAction) {
	if readOps[r.act.Req.Op] && r.err == nil && (r.resp == nil || r.resp.Error == "") {
		if m.readAt == nil {
			m.readAt = map[string]time.Time{}
		}
		m.readAt[r.act.Req.Op] = m.clockNow()
	}
	if readOps[r.act.Req.Op] {
		m.holdSelections(func() { next = m.applyResult(r) })
		if item := r.act.Attention; item != nil {
			m.finishAttention(*item)
		}
		return next
	}
	// The first message the result gives is the action's record in Activity.
	m.finishing = &r
	defer func() { m.finishing = nil }()
	return m.applyResult(r)
}

func (m *dashModel) applyResult(r dashResult) *app.DashAction {
	switch r.act.Req.Op {
	case helperipc.OpStartPlan:
		m.nvStartPlanResult(r)
		return nil
	case helperipc.OpControlStatus, helperipc.OpControl:
		if r.act.Req.Name == "" {
			return m.controlResult(r)
		}
	case opRemovalReview:
		m.removalQuestion(r)
		return nil
	case opRoutePlan:
		m.routePlanned(r)
		return nil
	case opRouteApply:
		return m.routeApplied(r)
	case opPolicyKeep:
		return m.policyKept(r)
	case opConnect:
		return m.connected(r)
	case helperipc.OpExec:
		return m.shellChecked(r)
	case opShell:
		return m.shellEnded(r)
	case helperipc.OpApply:
		if r.act.Req.DryRun {
			return m.policyPreviewed(r)
		}
	case helperipc.OpAllowRead:
		if r.act.Req.DryRun {
			return m.allowReadPreviewed(r)
		}
	case opPolicyWrite:
		m.busy = ""
		editAfter := m.polEditAfterWrite
		m.polEditAfterWrite = false
		if r.err != nil {
			m.say(term.Clean(r.err.Error()), true)
			return nil
		}
		m.polWant = r.resp.Log
		if !(m.mode == modeView && m.viewSec == viewVMRules) {
			m.mode = modePolicies // VM Rules stays: Policy Files selects the file when opened
		}
		m.sayResult(r.act.Done+" "+app.HomeShort(r.resp.Log), false)
		if editAfter && r.resp.Log != "" {
			name := filepath.Base(r.resp.Log)
			return &app.DashAction{Req: helperipc.Request{Op: opPolicyEdit}, Argv: []string{r.resp.Log}, Local: true,
				Busy: "editing " + name, Done: "Saved " + name}
		}
		return &app.DashAction{Req: helperipc.Request{Op: opPolicyScan}, Local: true}
	case opForwards:
		m.fwds, m.fwdErr = r.fwds, ""
		if r.err != nil {
			m.fwdErr = term.Clean(r.err.Error())
		}
		if r.err != nil && !app.OnlyAddressesMissing(r.err) {
			m.fwds = nil
		}
		return nil
	case helperipc.OpList:
		if r.err != nil {
			m.listErr = "Cannot reach the daemon: " + term.Clean(r.err.Error())
			m.settleRetry(false)
		} else if r.resp.Error != "" {
			m.listErr = term.Clean(r.resp.Error)
			m.settleRetry(false)
		} else {
			m.observeVMs(r.resp.VMs, r.act.Req.All)
			m.setVMs(r.resp.VMs)
			m.listFull = r.act.Req.All
			m.settleRetry(true)
			if v, ok := m.selected(); m.mode == modeInfo && ok && v.Name != m.infoVM && !m.liveShown() {
				return m.openInfo() // the selected VM changed under us
			}
		}
		return nil
	case helperipc.OpNetwork:
		switch {
		case r.err != nil:
			m.netErr = "Cannot reach the daemon"
		case r.resp.Error != "":
			m.netErr = term.Clean(r.resp.Error)
		default:
			m.net, m.netLoaded, m.netErr = r.resp.Net, true, ""
		}
		return nil
	case opFirewallState:
		m.fw, m.fwErr = r.fw, r.err
		return nil
	case opPeerList:
		m.peers, m.peersErr, m.peersLoaded = r.peers, r.err, true
		return nil
	case opHost:
		if r.err == nil {
			m.host = r.host
			m.noteHostUse()
		}
		return nil
	case opDetails:
		if r.err != nil {
			m.detailsErr = "Cannot read the VMs: " + term.Clean(term.ErrText(r.err))
		} else {
			key := keyAt(netRowKeys(m.netRows()), m.viewSel[viewNetActivity])
			m.details, m.netAct, m.netActOld, m.detailsErr, m.detailsMissing = r.det.info, r.det.net, r.det.old, "", r.det.missing
			m.viewSel[viewNetActivity], _ = reselect(netRowKeys(m.netRows()), key, m.viewSel[viewNetActivity])
		}
		return nil
	case opProjectChoices:
		return m.cloneChoices(r)
	case opProjectVMs, opProjectAcceptPlan:
		m.memberChoices(r)
		return nil
	case opProjects:
		m.setProjects(r)
		return nil
	case opDoctor:
		m.doctor, m.doctorErr = r.doc, ""
		return nil
	case opReport:
		if r.projects != nil || len(r.projectIssues) > 0 {
			m.homeIndex, m.homeIndexIssues, m.homeIndexRead = r.projects, r.projectIssues, true
			m.opened = slices.DeleteFunc(m.opened, func(p app.ProjectResult) bool {
				return slices.ContainsFunc(m.homeIndex, func(q app.ProjectResult) bool { return q.Path == p.Path })
			})
			if m.scopeWait && m.mode == modeMenu && m.menu.title == "Show Project" {
				m.scopeWait = false
				m.chooseScope() // now with the projects
			}
		}
		if r.err != nil {
			m.repErr = "Cannot read the inventory: " + term.Clean(term.ErrText(r.err))
			m.record(message{kind: recChange, result: resFailed, target: "Inventory", text: "Refresh failed: " + term.Clean(term.ErrText(r.err)), err: true, hostWide: true})
		} else {
			sel := &m.viewSel[viewAttention]
			key := keyAt(m.attentionKeys(), *sel)
			before, baseline := m.findings(), m.rep != nil
			if m.repErr != "" && baseline {
				m.record(message{kind: recChange, result: resCleared, target: "Inventory", text: "Reading resumed", hostWide: true})
			}
			m.rep, m.repErr = r.rep, ""
			if baseline {
				m.noteFindings(before, m.findings())
			}
			*sel, _ = reselect(m.attentionKeys(), key, *sel)
		}
		return nil
	case opStorage:
		if r.err != nil {
			m.stErr = "Cannot read the storage: " + term.Clean(r.err.Error())
		} else {
			m.setStorage(r.stor)
			m.nvPrefillImage()
		}
		if m.mode == modeLaunch && m.nv.scan {
			// The New VM form chose its image: read the policy files it
			// starts from, as they are now.
			m.nv.scan = false
			return &app.DashAction{Req: helperipc.Request{Op: opPolicyScan}, Local: true}
		}
		return nil
	case helperipc.OpVaultShow:
		if m.mode == modeVault && m.vaultName == r.act.Req.Name {
			switch {
			case r.err != nil:
				m.vaultErr = term.Clean(r.err.Error())
			case r.resp.Error != "":
				m.vaultErr = term.Clean(r.resp.Error)
			case len(r.resp.Vaults) != 1:
				m.vaultErr = "The helper does not report vault details. Install the current version of Scuro"
			default:
				m.vaultDetail = &r.resp.Vaults[0]
				m.vaultErr = ""
			}
		}
		return nil
	case opPolicyScan:
		awaitPolicy := m.nv.awaitImagePolicy
		if awaitPolicy {
			m.nv.awaitImagePolicy = false
		}
		if r.err != nil {
			m.polErr = "Cannot read the policies: " + term.Clean(r.err.Error())
			if awaitPolicy {
				m.nv.policyProblem = m.polErr + ". Choose a template, or select the image again"
			}
			m.polChooseFor = nil
			return nil
		}
		m.takeChecks(r.act.Argv, r.projects)
		// The files read stay listed when the VMs' policies cannot be read.
		m.setPolicies(r.pol, r.live)
		m.polIssues, m.polFirst, m.polVMErr = r.polIssues, r.polFirst, ""
		if r.liveErr != "" {
			m.polVMErr = "The policies of the VMs cannot be read: " + term.Clean(r.liveErr)
		}
		if awaitPolicy {
			m.nvImageDefaults()
		} else {
			m.nvRefreshAuto()
		}
		if m.polEditedPath != "" {
			edited := m.polEditedPath
			m.polEditedPath = ""
			m.offerEditedPolicyReview(edited)
		}
		if c := m.polChooseFor; c != nil {
			m.polChooseFor = nil
			cur, ok := app.VMOfName(m.allVMs, c.name)
			// Still on the same screen, with the same VM selected.
			still := ok && m.mode == c.back
			switch c.back {
			case modeList:
				sel, sok := m.selected()
				still = still && sok && sel.Name == c.name
			case modeInfo:
				still = still && m.infoVM == c.name
			case modeView:
				r, rok := m.ruleSelected()
				still = still && m.viewSec == viewVMRules && rok && r.name == c.name
			}
			switch {
			case !still:
				// The user moved on while the files were read.
			case !c.same(cur):
				m.say(term.Clean(app.LabelAndHost(cur.Label, cur.Name))+" changed while the policy files were read. Choose the VM again", true)
			default:
				m.chooseFileFor(cur, -1, c.back)
			}
		}
		if m.mode == modeView && m.viewSec == viewNetActivity {
			return m.viewAction(viewNetActivity) // a rule was added here: what it changed
		}
		return nil
	case helperipc.OpSecretListTyped:
		switch {
		case r.err != nil:
			m.secErr = "Cannot reach the daemon"
		case r.resp.Error != "":
			m.secErr = "Cannot read the secrets: " + term.Clean(r.resp.Error) + ". Verify that the host has the current version of Scuro"
		default:
			m.setSecrets(r.resp.TypedSecrets)
			m.secLocked = r.resp.SecretsLocked
		}
		return nil
	case helperipc.OpInfo:
		if m.infoVM == r.act.Req.Name {
			m.vmProjects = nil
			for _, p := range r.projects {
				if p.IsVMMember(m.infoVM) {
					m.vmProjects = append(m.vmProjects, p.Name)
				}
			}
			if len(r.projectIssues) > 0 {
				m.vmProjects = append(m.vmProjects, "Scan incomplete")
			}
			switch {
			case r.err != nil:
				m.info, m.infoErr = nil, "Cannot reach the daemon"
			case r.resp.Error != "":
				m.info, m.infoErr = nil, term.Clean(r.resp.Error)
			default:
				m.info, m.infoErr = r.resp.Info, ""
			}
			if m.mode == modeInfo && m.infoSec == detReach && !m.netLoaded && m.netErr == "" {
				// The routes of Access are joined from both ends.
				return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpNetwork}}
			}
		}
		return nil
	case helperipc.OpLogs:
		if r.act.Req.Follow != nil {
			m.liveLogRead(r)
			return nil
		}
		if m.mode == modeLogs && m.logsVM == r.act.Req.Name {
			switch {
			case r.err != nil:
				m.logs = "Cannot reach the daemon: " + r.err.Error()
			case r.resp.Error != "":
				m.logs = r.resp.Error
			default:
				m.logs = r.resp.Log
			}
		}
		return nil
	}
	m.busy = ""
	if r.act.Req.Op == opAttest {
		if r.err != nil {
			m.say("Cannot attest "+term.Clean(r.act.Req.Name)+": "+term.Clean(r.err.Error()), true)
		} else {
			m.say(r.resp.Log, !r.ok)
			if m.attests == nil {
				m.attests = map[string]attestNote{}
			}
			// Kept for the Security section, for this process of the VM.
			m.attests[r.act.Req.Name] = attestNote{at: m.clockNow(), ok: r.ok, text: r.resp.Log, pid: r.act.Tgt.Pid}
		}
		return nil
	}
	if r.act.Req.Op == helperipc.OpSecretRemove && r.err == nil && r.resp.Error == "" && m.mode == modeSecret {
		m.mode = modeSecrets // the secret is gone: back to the list
	}
	if r.act.Req.Op == helperipc.OpSecretSetTyped && r.act.Req.SecretCreateOnly && r.err == nil && r.resp.Error == "" {
		m.secWant = r.act.Req.Name
	}
	switch {
	case r.err != nil && r.act.Local:
		m.say(term.Clean(r.err.Error()), true)
	case r.err != nil && unanswered(r.err):
		m.say(noReplyText(r.act.Req.Op, r.err), true)
	case r.err != nil:
		m.say("Cannot reach the daemon: "+term.Clean(r.err.Error()), true)
	case r.act.Req.Op == helperipc.OpForwardCheck && r.resp.ForwardCode != proto.CodeOK:
		hint := app.ForwardCheckHint(r.resp.ForwardCode, r.resp.Error)
		if hint == "" && r.resp.ForwardCode != proto.CodeDenied {
			hint = "Service check was not confirmed"
		}
		m.say(term.Clean(strings.TrimSpace(hint+" "+r.resp.Error)), true)
	case r.act.Req.Op == helperipc.OpControl && helperipc.IsOldDaemon(r.act.Req.Op, r.resp.Error):
		m.say("The running Scuro service is older than this dashboard and cannot block the network of one VM", true)
	case r.resp.Error != "":
		m.say(term.Clean(r.resp.Error), true)
	default:
		// What a change of a VM did to projects follows its result.
		done, warn := r.act.Done, false
		if n := len(r.projectNames); n > 0 {
			done += ". Updated the " + term.Plural(n, "project", "projects") + " " + term.Clean(strings.Join(r.projectNames, ", "))
		}
		if len(r.projectIssues) > 0 && r.act.Req.Op != opProjectChoices {
			done += ". " + term.Clean(strings.Join(r.projectIssues, ". "))
			warn = true
		}
		if r.act.Connect && (r.act.Req.Op == helperipc.OpStart || r.act.Req.Op == helperipc.OpStartSaved) {
			// Started to log in: the session goes to this boot only.
			m.mode = modeList
			if m.listSec == listRunning {
				m.listSec = listAll
			}
			m.sayResult(done, warn)
			if len(r.resp.VMs) != 1 || r.resp.VMs[0].Instance == "" {
				m.say("Cannot connect. The started VM could not be identified. Check Machines", true)
				return nil
			}
			return m.connectTo(r.resp.VMs[0])
		}
		if r.act.Req.Op == helperipc.OpStart && len(r.resp.VMs) > 0 {
			// A new VM may end in seconds: show it and its console at once,
			// including after it has stopped.
			if m.listSec == listRunning {
				m.listSec = listAll
			}
			if m.set.AfterStart == "list" {
				m.mode = modeList
				m.sayResult(done, warn)
				return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpList, All: m.wantAll()}}
			}
			m.mode, m.logsVM, m.logs, m.logOff = modeLogs, r.resp.VMs[0].Name, "", 0
			m.sayResult(done, warn)
			return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpLogs, Name: m.logsVM, Lines: m.logLines()}}
		}
		msg := done
		if r.act.Req.Op == helperipc.OpVaultUpgrade && r.act.Req.VaultUpgrade == helperipc.VaultUpgradePlan && len(r.resp.Vaults) == 1 {
			msg = "Planned the upgrade: " + term.Clean(strings.Join(r.resp.Vaults[0].UpgradeChanges, ", ")) + ". Press u to upgrade the vault"
		}
		if r.act.Req.Op == helperipc.OpApply && len(r.act.Argv) >= 1 {
			m.sayResult(m.policyApplied(r))
			break
		}
		if r.act.Req.Op == helperipc.OpAllowRead {
			m.sayResult(m.allowReadOutcome(r))
			break
		}
		if r.act.Req.Op == opPolicyEdit && r.resp.Log == "unchanged" {
			m.sayResult("No changes to "+term.Clean(filepath.Base(r.act.Argv[0])), false)
			break
		}
		if w := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(r.resp.Log), "warning:")); w != "" && r.act.Req.Op != helperipc.OpLogs {
			msg += " (" + term.Clean(strings.Split(w, "\n")[0]) + ")"
		}
		m.sayResult(msg, warn)
	}
	if r.act.Req.Op == opVaultVerify {
		if m.inVaultContext() {
			// The full result was already recorded in Activity above; suppress
			// the duplicate status banner while the result dialog is displayed.
			m.status, m.statusE, m.statusAt = "", false, time.Time{}
			m.showVaultVerifyResult(r.vaultVerify, r.err)
		}
		return nil
	}
	// Activity follows a project renamed here, and lets go of one deleted
	// here, as do the projects opened this session.
	if r.err == nil && (r.resp == nil || r.resp.Error == "") {
		switch r.act.Req.Op {
		case opProjectRename:
			if r.path != "" {
				m.renameRecords(r.act.Req.Name, r.path)
				for i := range m.opened {
					if m.opened[i].Path == r.act.Req.Name {
						m.opened[i].Path, m.opened[i].Name = r.path, r.act.Req.NewName
					}
				}
				delete(m.checks, r.act.Req.Name)
			}
		case opProjectDelete:
			m.detachRecords(r.act.Req.Name)
			m.opened = slices.DeleteFunc(m.opened, func(p app.ProjectResult) bool { return p.Path == r.act.Req.Name })
			delete(m.checks, r.act.Req.Name)
		}
	}
	// The Home selection follows a rename made here, and returns to All
	// after a delete made here, saying why.
	if m.scope.path != "" && m.scope.path == r.act.Req.Name && r.err == nil && (r.resp == nil || r.resp.Error == "") {
		switch r.act.Req.Op {
		case opProjectRename:
			if r.path != "" {
				m.scope = homeScope{r.path, r.act.Req.NewName}
			}
		case opProjectDelete:
			m.setScope(homeScope{})
			m.say("The selected project was deleted. Home shows all projects", false)
		}
	}
	// Show the new state at once instead of at the next tick.
	switch r.act.Req.Op {
	case opProjectAdd, opProjectRemove, opProjectRename, opProjectAccept, opProjectConnect, opProjectDisconnect:
		if m.mode == modeView && m.viewSec == viewProjects && m.projectPath == r.act.Req.Name {
			if r.act.Req.Op == opProjectRename && r.err == nil {
				return m.openProject(r.path)
			}
			return m.viewAction(viewProjects)
		}
	case opProjectDelete:
		if m.mode == modeView && m.viewSec == viewProjects {
			if m.projectPath == r.act.Req.Name && r.err == nil {
				return m.openProject("")
			}
			return m.viewAction(viewProjects)
		}
	case opProjectCreate:
		if m.mode == modeView && m.viewSec == viewProjects {
			if r.err == nil && r.resp.Error == "" {
				return m.openProject(r.path)
			}
			return m.viewAction(viewProjects)
		}
	case opPolicyEdit, helperipc.OpApply, helperipc.OpAllowRead:
		if r.act.Req.Op == opPolicyEdit && r.err == nil && r.resp.Log != "unchanged" && len(r.act.Argv) > 0 {
			m.polEditedPath = r.act.Argv[0]
		}
		// The files and the VMs' policies as they are now, and the checks of
		// the projects the VM is in.
		var recheck []string
		if r.act.Req.Op != opPolicyEdit {
			recheck = m.projectsOfVM(r.act.Req.Name)
		}
		return &app.DashAction{Req: helperipc.Request{Op: opPolicyScan}, Local: true, Argv: recheck}
	case opFirewallEdit:
		return &app.DashAction{Req: helperipc.Request{Op: opFirewallState}, Local: true}
	case helperipc.OpVaultRemove, helperipc.OpDiskRemove, helperipc.OpImageRemove, opImageSign, opImagePrune, opVaultKeygen, opVaultBackup, opVaultRestore:
		return &app.DashAction{Req: helperipc.Request{Op: opStorage}, Local: true}
	case helperipc.OpVaultUpgrade:
		if m.mode == modeVault {
			return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpVaultShow, Name: m.vaultName}}
		}
		return &app.DashAction{Req: helperipc.Request{Op: opStorage}, Local: true}
	case opForwardStop, opForwardOpen:
		return &app.DashAction{Req: helperipc.Request{Op: opForwards}, Local: true}
	case opGPUHandoff:
		m.vmsMoved = true // the card changed driver: read the host's devices again too
		return &app.DashAction{Req: helperipc.Request{Op: opStorage}, Local: true}
	}
	if op := r.act.Req.Op; op == helperipc.OpSecretSetTyped || op == helperipc.OpSecretRemove {
		return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpSecretListTyped}}
	}
	return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpList, All: m.wantAll()}}
}
