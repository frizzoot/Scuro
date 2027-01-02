package dashboard

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/strictjson"
	"scuro/internal/term"
)

// The Settings screen: how the dashboard itself behaves for this user. Nothing
// in the Dashboard section reaches the daemon or a VM. The choices are kept in one small JSON file
// in the user's configuration directory (dashboard.json, mode 0600), read
// strictly: unknown fields and values outside the choices are refused, and the
// defaults are used instead.
//
// The zero value of dashSettings is the defaults, so a missing file, a test
// model and a first start all behave the same.

type dashSettings struct {
	// RefreshSeconds: how often the lists are read again. 0 is the default (2).
	RefreshSeconds int `json:"refresh_seconds,omitempty"`
	// StartSection: the section in the first screen, or "" for its default.
	StartSection string `json:"start_section,omitempty"`
	// ReadOnly: start in read-only mode.
	ReadOnly bool `json:"read_only,omitempty"`
	// Activity: the turning mark while something runs or loads: "" (on) or "off".
	Activity string `json:"activity,omitempty"`
	// MessageSeconds: how long a result stays on the bottom line. 0 is the default (6).
	MessageSeconds int `json:"message_seconds,omitempty"`
	// StartScreen: the screen shown first: "" (Machines) or a screen's name in lower case.
	StartScreen string `json:"start_screen,omitempty"`
	// AfterStart: what a new VM's start leads to: "" (its console) or "list".
	AfterStart string `json:"after_start,omitempty"`
	// IdleLockMinutes: minutes without a key before the dashboard locks
	// itself to read-only. 0 is off.
	IdleLockMinutes int `json:"idle_lock_minutes,omitempty"`
	// Sort: the order of the Machines list: "" (as listed), "name", "state" or "uptime".
	Sort string `json:"sort,omitempty"`
	// Clock: times of day as "" (24-hour) or "12" (12-hour).
	Clock string `json:"clock,omitempty"`
	// Theme: the colours of the dashboard: "" (default: Scuro Dark on 256-color
	// and truecolor terminals), "Terminal" (explicit terminal colours), or a
	// bundled theme's name.
	Theme string `json:"theme,omitempty"`
	// Mouse: the wheel and presses in the dashboard: "" (on) or "off".
	Mouse string `json:"mouse,omitempty"`
}

const (
	defaultRefreshSeconds = 2
	defaultMessageSeconds = 6
	maxSettingsBytes      = 4096
	defaultTheme          = "Scuro Dark"
	themeTerminal         = "Terminal"
)

var (
	refreshChoices = []int{1, 2, 5, 10, 30}
	messageChoices = []int{3, 6, 12, 30}
	idleChoices    = []int{0, 5, 15, 30, 60}
	sortChoices    = []string{"", "name", "state", "uptime"}
)

// startScreens are the screens the dashboard can open on, as saved: every
// screen but Settings, the first as "".
func startScreens() []string {
	out := make([]string, 0, numScreens-1)
	for g, n := range screenNames {
		switch g {
		case screenSettings:
		case screenMachines:
			out = append(out, "")
		default:
			out = append(out, strings.ToLower(n))
		}
	}
	return out
}

func indexStr(vals []string, v string) int {
	for i, c := range vals {
		if c == v {
			return i
		}
	}
	return -1
}

// startScreen is the screen to open on.
func (s dashSettings) startScreen() int {
	if g := indexStr(startScreens(), s.StartScreen); g >= 0 {
		return g // Settings comes last, so the place is the screen
	}
	return screenMachines
}

// clock writes a time of day the way Settings asks.
func (s dashSettings) clock(t time.Time) string {
	if s.Clock == "12" {
		return t.Format("3:04:05 PM")
	}
	return t.Format("15:04:05")
}

func (s dashSettings) refresh() time.Duration {
	if s.RefreshSeconds == 0 {
		return defaultRefreshSeconds * time.Second
	}
	return time.Duration(s.RefreshSeconds) * time.Second
}

func (s dashSettings) messageTime() time.Duration {
	if s.MessageSeconds == 0 {
		return defaultMessageSeconds * time.Second
	}
	return time.Duration(s.MessageSeconds) * time.Second
}

func (s dashSettings) activityOn() bool { return s.Activity != "off" }

func (s dashSettings) mouseOn() bool { return s.Mouse != "off" }

// valid reports the first value that is not one of the choices.
func (s dashSettings) valid() error {
	in := func(v int, choices []int) bool {
		for _, c := range choices {
			if v == c {
				return true
			}
		}
		return v == 0
	}
	switch {
	case !in(s.RefreshSeconds, refreshChoices):
		return fmt.Errorf("refresh_seconds %d is not one of %v", s.RefreshSeconds, refreshChoices)
	case !in(s.MessageSeconds, messageChoices):
		return fmt.Errorf("message_seconds %d is not one of %v", s.MessageSeconds, messageChoices)
	case s.StartSection != "" && s.StartSection != "all":
		return fmt.Errorf("start_section %q is not \"all\"", s.StartSection)
	case s.Mouse != "" && s.Mouse != "off":
		return fmt.Errorf("mouse %q is not \"off\"", s.Mouse)
	case s.Activity != "" && s.Activity != "off":
		return fmt.Errorf("activity %q is not \"off\"", s.Activity)
	case indexStr(startScreens(), s.StartScreen) < 0:
		return fmt.Errorf("start_screen %q is not a screen", s.StartScreen)
	case s.AfterStart != "" && s.AfterStart != "list":
		return fmt.Errorf("after_start %q is not \"list\"", s.AfterStart)
	case !in(s.IdleLockMinutes, idleChoices):
		return fmt.Errorf("idle_lock_minutes %d is not one of %v", s.IdleLockMinutes, idleChoices)
	case indexStr(sortChoices, s.Sort) < 0:
		return fmt.Errorf("sort %q is not name, state or uptime", s.Sort)
	case s.Clock != "" && s.Clock != "12":
		return fmt.Errorf("clock %q is not \"12\"", s.Clock)
	}
	if _, ok := paletteOf(s.Theme); s.Theme != "" && s.Theme != themeTerminal && !ok {
		return fmt.Errorf("theme %q is not a known theme", s.Theme)
	}
	return nil
}

// dashSettingsPath is where the settings are kept, or "" when the user has no
// configuration directory (they then last for the session only).
func dashSettingsPath() string {
	dir := app.DefaultKeyDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "dashboard.json")
}

// loadDashSettings reads the file. A missing file is the defaults (zero value,
// which selects Scuro Dark on 256-color and truecolor terminals) and no error;
// a file that cannot be used is the defaults and an error to show.
func loadDashSettings(path string) (dashSettings, error) {
	var s dashSettings
	if path == "" {
		return s, nil
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxSettingsBytes+1))
	if err != nil {
		return s, err
	}
	if len(b) > maxSettingsBytes {
		return s, errors.New("the file is too large")
	}
	var got dashSettings
	if err := strictjson.Stored(b, &got); err != nil {
		return s, err
	}
	if got.Theme != "" && got.Theme != themeTerminal {
		if _, ok := paletteOf(got.Theme); !ok {
			got.Theme = themeTerminal // a theme that is no longer offered: back to the terminal's colours
		}
	}
	if err := got.valid(); err != nil {
		return s, err
	}
	return got, nil
}

// saveDashSettings writes the file whole, through a temporary file, so a
// reader never sees half of it.
func saveDashSettings(path string, s dashSettings) error {
	if path == "" {
		return errors.New("no configuration directory")
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".dashboard-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// settingChoice is one value a setting can take.
type settingChoice struct{ label, note string }

// settingRow is one line of the Settings screen.
type settingRow struct {
	// id names the row in the order below and in tests; it never changes
	// when a label does.
	id         string
	name, note string
	choices    []settingChoice
	get        func(s dashSettings) int // the index of the current choice
	set        func(s *dashSettings, i int)
	// locked says why the setting cannot be changed in this session ("" when
	// it can), and what it is held at.
	locked func(m *dashModel) (value string, held bool)
	// hover, when set, is called as the cursor moves over choice i in the
	// list, to show it before it is chosen.
	hover func(m *dashModel, i int)
}

func secondsChoices(vals []int, def int) []settingChoice {
	out := make([]settingChoice, len(vals))
	for i, v := range vals {
		out[i].label = fmt.Sprintf("%d %s", v, term.Plural(v, "second", "seconds"))
		if v == def {
			out[i].note = "Default"
		}
	}
	return out
}

func indexOf(vals []int, v, def int) int {
	if v == 0 {
		v = def
	}
	for i, c := range vals {
		if c == v {
			return i
		}
	}
	return 0
}

// setAt stores choice i of vals, keeping the default as "not set".
func setAt(dst *int, vals []int, i, def int) {
	*dst = vals[i]
	if vals[i] == def {
		*dst = 0
	}
}

func startScreenChoices() []settingChoice {
	var out []settingChoice
	for g, n := range screenNames {
		switch g {
		case screenSettings:
		case screenMachines:
			out = append(out, settingChoice{n, "Default"})
		default:
			out = append(out, settingChoice{n, ""})
		}
	}
	return out
}

func idleLockChoices() []settingChoice {
	out := []settingChoice{{"Off", "Default"}}
	for _, v := range idleChoices[1:] {
		out = append(out, settingChoice{fmt.Sprintf("%d minutes", v), ""})
	}
	return out
}

// settingRows is filled in init: its choices name the screens.
var settingRows []settingRow

// settingOrder is the order of the Settings rows, by id: looks, then where
// the dashboard opens and how its list reads, then timing, then the guards.
var settingOrder = []string{"theme", "clock", "start_screen", "start_section", "sort", "after_start",
	"refresh", "message", "spinner", "mouse", "read_only", "idle_lock"}

func init() {
	all := append(append([]settingRow{themeRow}, settingRows0...), settingRows1...)
	for _, id := range settingOrder {
		for _, r := range all {
			if r.id == id {
				settingRows = append(settingRows, r)
			}
		}
	}
}

var settingRows1 = []settingRow{
	{
		id: "start_screen", name: "Startup Screen", note: "Screen Shown at Start",
		choices: startScreenChoices(),
		get:     func(s dashSettings) int { return s.startScreen() },
		set:     func(s *dashSettings, i int) { s.StartScreen = startScreens()[i] },
	},
	{
		id: "after_start", name: "After VM Start", note: "View After Starting a VM",
		choices: []settingChoice{{"Console Log", "Default"}, {"List", "Machine List"}},
		get: func(s dashSettings) int {
			if s.AfterStart == "list" {
				return 1
			}
			return 0
		},
		set: func(s *dashSettings, i int) { s.AfterStart = []string{"", "list"}[i] },
	},
	{
		id: "idle_lock", name: "Read-Only After Inactivity", note: "Stops Edits, Not a Screen Lock",
		choices: idleLockChoices(),
		get:     func(s dashSettings) int { return indexOf(idleChoices, s.IdleLockMinutes, 0) },
		set:     func(s *dashSettings, i int) { s.IdleLockMinutes = idleChoices[i] },
	},
	{
		id: "sort", name: "Machine Sort Order", note: "Machine List Order",
		choices: []settingChoice{{"As Listed", "Default"}, {"Hostname", ""}, {"State", "Running, Paused, Stopped"}, {"Uptime", "Longest Running First"}},
		get:     func(s dashSettings) int { return max(indexStr(sortChoices, s.Sort), 0) },
		set:     func(s *dashSettings, i int) { s.Sort = sortChoices[i] },
	},
	{
		id: "clock", name: "Time Format", note: "12 or 24-Hour Clock",
		choices: []settingChoice{{"24-Hour", "Default"}, {"12-Hour", ""}},
		get: func(s dashSettings) int {
			if s.Clock == "12" {
				return 1
			}
			return 0
		},
		set: func(s *dashSettings, i int) { s.Clock = []string{"", "12"}[i] },
	},
}

// themeIndex is the place of a theme in the Theme list: 0 is Scuro Dark
// (default), 1 is Scuro Light, 2 is Terminal (explicit terminal colors), then
// the remaining bundled themes.
func themeIndex(name string) int {
	if name == "" {
		name = defaultTheme
	}
	if name == themeTerminal {
		return 2
	}
	idx := 0
	for _, p := range palettes {
		if idx == 2 {
			idx++ // slot 2 is Terminal
		}
		if p.name == name {
			return idx
		}
		idx++
	}
	return 0
}

func themeAt(i int) string {
	if i == 0 {
		return "" // default (Scuro Dark)
	}
	if i == 2 {
		return themeTerminal
	}
	pi := i
	if i > 2 {
		pi = i - 1
	}
	if pi < 0 || pi >= len(palettes) {
		return ""
	}
	return palettes[pi].name
}

func themeChoices() []settingChoice {
	out := make([]settingChoice, 0, len(palettes)+1)
	for i, p := range palettes {
		if i == 2 {
			out = append(out, settingChoice{themeTerminal, "Terminal colors"})
		}
		note := "Dark"
		if p.light {
			note = "Light"
		}
		if p.name == defaultTheme {
			note = "Default"
		}
		out = append(out, settingChoice{p.name, note})
	}
	return out
}

var themeRow = settingRow{
	id: "theme", name: "Theme", note: "Dashboard Colors",
	choices: themeChoices(),
	get:     func(s dashSettings) int { return themeIndex(s.Theme) },
	set:     func(s *dashSettings, i int) { s.Theme = themeAt(i) },
	hover:   func(m *dashModel, i int) { m.themeTry, m.themeHover = true, themeAt(i) },
}

var settingRows0 = []settingRow{
	{
		id: "refresh", name: "Refresh Interval", note: "Data Update Frequency",
		choices: secondsChoices(refreshChoices, defaultRefreshSeconds),
		get:     func(s dashSettings) int { return indexOf(refreshChoices, s.RefreshSeconds, defaultRefreshSeconds) },
		set:     func(s *dashSettings, i int) { setAt(&s.RefreshSeconds, refreshChoices, i, defaultRefreshSeconds) },
		locked: func(m *dashModel) (string, bool) {
			if m.everyFixed == 0 {
				return "", false
			}
			n := int(m.everyFixed / time.Second)
			return fmt.Sprintf("%d %s", n, term.Plural(n, "second", "seconds")), true
		},
	},
	{
		id: "start_section", name: "Default Machine View", note: "Machines Shown at Start",
		choices: []settingChoice{{"Active", "Default"}, {"All", "Running, Paused and Stopped"}},
		get: func(s dashSettings) int {
			return max(indexStr([]string{"", "all"}, s.StartSection), 0)
		},
		set: func(s *dashSettings, i int) { s.StartSection = []string{"", "all"}[i] },
	},
	{
		id: "read_only", name: "Read-Only Mode", note: "Changes Disabled",
		choices: []settingChoice{{"Off", "Default"}, {"On", "Prevents Accidental Changes"}},
		get: func(s dashSettings) int {
			if s.ReadOnly {
				return 1
			}
			return 0
		},
		set: func(s *dashSettings, i int) { s.ReadOnly = i == 1 },
		locked: func(m *dashModel) (string, bool) {
			return "On", m.roFixed
		},
	},
	{
		id: "spinner", name: "Progress Spinner", note: "Turning Mark While Work Runs",
		choices: []settingChoice{{"On", "Default"}, {"Off", "Text Only"}},
		get: func(s dashSettings) int {
			if s.Activity == "off" {
				return 1
			}
			return 0
		},
		set: func(s *dashSettings, i int) { s.Activity = []string{"", "off"}[i] },
	},
	{
		id: "mouse", name: "Mouse", note: "Wheel and Click",
		choices: []settingChoice{{"On", "Default"}, {"Off", "Keyboard Only"}},
		get: func(s dashSettings) int {
			if s.Mouse == "off" {
				return 1
			}
			return 0
		},
		set: func(s *dashSettings, i int) { s.Mouse = []string{"", "off"}[i] },
	},
	{
		id: "message", name: "Message Duration", note: "Status Message Time",
		choices: secondsChoices(messageChoices, defaultMessageSeconds),
		get:     func(s dashSettings) int { return indexOf(messageChoices, s.MessageSeconds, defaultMessageSeconds) },
		set:     func(s *dashSettings, i int) { setAt(&s.MessageSeconds, messageChoices, i, defaultMessageSeconds) },
	},
}

// fixedNote marks a value given when the dashboard was started (a flag or the
// environment), which holds for the session.
const fixedNote = " (set at start)"

// refreshEvery is the time between refreshes in this session.
func (m *dashModel) refreshEvery() time.Duration {
	if m.everyFixed > 0 {
		return m.everyFixed
	}
	return m.set.refresh()
}

// applySettings puts the settings into effect.
func (m *dashModel) applySettings() {
	if m.set.IdleLockMinutes == 0 {
		m.idleLocked = false
	}
	m.readOnly = m.roFixed || m.set.ReadOnly || m.idleLocked
	if m.loaded {
		m.setVMs(m.allVMs) // the order may have changed
	}
}

// checkIdle locks the dashboard to read-only when no key was pressed for the
// time Settings gives. Anything half typed or half asked is dropped, so a
// screen left open holds no pending secret or question.
func (m *dashModel) checkIdle(now time.Time) {
	n := m.set.IdleLockMinutes
	if n == 0 || m.idleLocked || m.lastKey.IsZero() || now.Sub(m.lastKey) < time.Duration(n)*time.Minute {
		return
	}
	switch m.mode {
	case modeInput:
		m.in.wipe()
		m.mode = m.in.back
	case modeText:
		m.text.buf = nil
		m.mode = m.text.back
	case modeConfirm:
		m.mode, m.confirm, m.confirmDo = m.confirmBack, nil, nil
	case modeTypeConfirm:
		m.mode = modeStorage
	case modeMenu:
		m.mode = m.menu.back
	}
	if m.terminal != nil {
		m.terminal.typing = false
	}
	m.idleLocked = true
	m.applySettings()
	m.say(fmt.Sprintf("Read-only after %d minutes without a key press. Press u to resume editing", n), false)
}

// unlock ends the idle lock.
func (m *dashModel) unlock() {
	m.idleLocked = false
	m.applySettings()
	m.say("Editing resumed", false)
}

// sortVMs puts a list in the order Settings asks for; "" keeps it as listed.
func (m *dashModel) sortVMs(vms []helperipc.VMInfo) []helperipc.VMInfo {
	rank := func(v helperipc.VMInfo) int {
		switch app.State(v) {
		case helperipc.StateStopped:
			return 2
		case helperipc.StatePaused:
			return 1
		}
		return 0
	}
	var less func(a, b helperipc.VMInfo) bool
	switch m.set.Sort {
	case "name":
		less = func(a, b helperipc.VMInfo) bool { return a.Name < b.Name }
	case "state":
		less = func(a, b helperipc.VMInfo) bool { return rank(a) < rank(b) }
	case "uptime":
		// The earliest start first; VMs that are not running last.
		less = func(a, b helperipc.VMInfo) bool {
			if (a.Started == 0) != (b.Started == 0) {
				return b.Started == 0
			}
			return a.Started < b.Started
		}
	default:
		return vms
	}
	out := append([]helperipc.VMInfo(nil), vms...)
	sort.SliceStable(out, func(i, j int) bool { return less(out[i], out[j]) })
	return out
}

func (m *dashModel) settingsKey(k dashKey) *app.DashAction {
	if m.setSec == 1 {
		return m.controlSettingsKey(k)
	}
	k, handled, act := m.globalKey(k)
	if handled {
		return act
	}
	switch k.code {
	case keyUp, keyDown, keyPgUp, keyPgDn, keyHome, keyEnd:
		moveSel(&m.setSel, len(settingRows), k.code)
	case keyEnter:
		return m.settingChange()
	case keyRune:
		switch k.r {
		case 'm':
			m.openMessages()
		}
	}
	return nil
}

// settingChange opens the choices of the selected setting.
func (m *dashModel) settingChange() *app.DashAction {
	if m.setSel < 0 || m.setSel >= len(settingRows) {
		return nil
	}
	row := settingRows[m.setSel]
	if row.locked != nil {
		if _, held := row.locked(m); held {
			m.say(row.name+" was set at dashboard start. It applies for this session", true)
			return nil
		}
	}
	items := make([]menuItem, len(row.choices))
	for i, c := range row.choices {
		items[i] = menuItem{label: c.label, note: c.note}
	}
	defer func() {
		if row.hover != nil && m.mode == modeMenu {
			m.menu.hover = func(i int) { row.hover(m, i) }
			m.menu.hover(m.menu.sel)
		}
	}()
	m.askMenu(row.name, items, row.get(m.set), modeSettings, func(i int) *app.DashAction {
		if i == row.get(m.set) {
			return nil
		}
		row.set(&m.set, i)
		m.lastKey = m.clockNow() // an idle lock counts from now
		m.applySettings()
		msg := row.name + ": " + row.choices[i].label
		if m.saveSettings != nil {
			if err := m.saveSettings(m.set); err != nil {
				m.say(msg+". It applies for this session only. Cannot save it: "+term.Clean(term.ErrText(err)), true)
				return nil
			}
		}
		m.say(msg, false)
		return nil
	})
	return nil
}

// settingsScreen draws the settings as a table: name, value, meaning.
func (m *dashModel) settingsScreen(w, room int) []string {
	if m.setSec == 1 {
		return m.controlSettingsScreen(w, room)
	}
	head := m.fit([]seg{{" Changes apply at once and are saved for each user", term.AnsiDim}}, w, false, "")
	cols := []tcol{{head: "SETTING"}, {head: "VALUE"}, {head: "DESCRIPTION", drop: 1, last: true}}
	var rows [][]tcell
	for _, r := range settingRows {
		value, style := r.choices[r.get(m.set)].label, term.AnsiBrightCyan
		if r.locked != nil {
			if v, held := r.locked(m); held {
				value, style = v+fixedNote, term.AnsiYellow
			}
		}
		rows = append(rows, []tcell{{r.name, term.AnsiBold}, {value, style}, {r.note, ""}})
	}
	return append([]string{head, ""}, m.table(cols, rows, m.setSel, w, room-2)...)
}
