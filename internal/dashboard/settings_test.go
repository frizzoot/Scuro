package dashboard

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// onSetting opens Settings with the named setting selected.
func onSetting(t *testing.T, m *dashModel, name string) {
	t.Helper()
	press(m, "7")
	for i, r := range settingRows {
		if r.name == name {
			m.setSel = i
			return
		}
	}
	t.Fatalf("no setting %q", name)
}

func TestSettingsFileRoundTripAndStrictness(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scuro", "dashboard.json")
	if s, err := loadDashSettings(path); err != nil || s != (dashSettings{}) {
		t.Fatalf("a missing file is the defaults: %+v %v", s, err)
	}
	want := dashSettings{RefreshSeconds: 5, StartSection: "all", ReadOnly: true, Activity: "off", MessageSeconds: 12}
	if err := saveDashSettings(path, want); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("the file is private: %v %v", st, err)
	}
	if got, err := loadDashSettings(path); err != nil || got != want {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	for _, bad := range []string{
		`{"refresh_seconds": 7}`,
		`{"message_seconds": -1}`,
		`{"start_section": "stopped"}`,
		`{"activity": "fast"}`,
		`{"colour": "pink"}`,
		`{} {}`,
		`[]`,
		`{"start_section": "` + strings.Repeat("a", maxSettingsBytes) + `"}`,
	} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := loadDashSettings(path); err == nil || got != (dashSettings{}) {
			t.Errorf("%.40s: want the defaults and an error, got %+v %v", bad, got, err)
		}
	}
}

func TestSettingsDefaults(t *testing.T) {
	var s dashSettings
	if s.refresh() != 2*time.Second || s.messageTime() != 6*time.Second || !s.activityOn() {
		t.Errorf("defaults: %v %v %v", s.refresh(), s.messageTime(), s.activityOn())
	}
	for _, r := range settingRows {
		if c := r.choices[r.get(s)]; c.note != "Default" {
			t.Errorf("%s: the zero value shows %q, which is not marked Default", r.name, c.label)
		}
		for i := range r.choices { // every choice can be stored and read back
			var x dashSettings
			r.set(&x, i)
			if r.get(x) != i || x.valid() != nil {
				t.Errorf("%s choice %d: reads back as %d (%v)", r.name, i, r.get(x), x.valid())
			}
		}
	}
}

func TestSettingsScreenChangesAndSaves(t *testing.T) {
	m := testModel()
	m.h = 24 // every setting on screen, with no "Rows ... of" line
	var saved []dashSettings
	m.saveSettings = func(s dashSettings) error { saved = append(saved, s); return nil }
	onSetting(t, m, "Refresh Interval")
	out := plainRender(m)
	for _, want := range []string{"[7 Settings]", "SETTING", "Refresh Interval", "2 seconds", "Read-Only Mode", "Progress Spinner", "Message Duration", "Enter Change"} {
		if !strings.Contains(out, want) {
			t.Errorf("the Settings screen lacks %q:\n%s", want, out)
		}
	}
	// Refresh interval: Enter lists the choices with the current one selected.
	press(m, "\r")
	if m.mode != modeMenu || m.menu.sel != 1 || !strings.Contains(plainRender(m), "10 seconds") {
		t.Fatalf("Enter opens the choices: mode %v sel %d", m.mode, m.menu.sel)
	}
	press(m, "\x1b[B\r") // one down: 5 seconds
	if m.mode != modeSettings || m.set.RefreshSeconds != 5 || m.refreshEvery() != 5*time.Second || len(saved) != 1 {
		t.Fatalf("after choosing: mode %v %+v saved %d", m.mode, m.set, len(saved))
	}
	if m.status != "Refresh Interval: 5 seconds" || m.statusE {
		t.Errorf("status %q", m.status)
	}
	// Choosing the same value again saves nothing.
	press(m, "\r\r")
	if len(saved) != 1 {
		t.Errorf("an unchanged value was saved")
	}
	// Read-only mode takes effect at once, and can be turned off again here.
	onSetting(t, m, "Read-Only Mode")
	press(m, "\r\x1b[B\r")
	if !m.readOnly || !m.set.ReadOnly || !strings.Contains(plainRender(m), "READ ONLY") {
		t.Fatalf("read-only on: %v %+v", m.readOnly, m.set)
	}
	press(m, "\r\x1b[A\r")
	if m.readOnly || m.set.ReadOnly {
		t.Fatalf("read-only off again: %v %+v", m.readOnly, m.set)
	}
}

func TestSettingsGivenAtStartHold(t *testing.T) {
	m := testModel()
	m.h = 24
	m.roFixed, m.everyFixed = true, 7*time.Second
	m.applySettings()
	m.saveSettings = func(dashSettings) error { t.Error("a held setting was saved"); return nil }
	onSetting(t, m, "Refresh Interval")
	out := plainRender(m)
	if !strings.Contains(out, "7 seconds (set at start)") || !strings.Contains(out, "On (set at start)") {
		t.Errorf("held values are marked:\n%s", out)
	}
	press(m, "\r")
	if m.mode != modeSettings || !m.statusE || m.refreshEvery() != 7*time.Second {
		t.Errorf("the interval given at start cannot be changed: mode %v %q", m.mode, m.status)
	}
	onSetting(t, m, "Read-Only Mode")
	press(m, "\r")
	if m.mode != modeSettings || !m.readOnly {
		t.Errorf("read-only given at start cannot be turned off: mode %v", m.mode)
	}
}

func TestSettingsSaveFailureIsSaid(t *testing.T) {
	m := testModel()
	m.saveSettings = func(dashSettings) error { return os.ErrPermission }
	onSetting(t, m, "Refresh Interval")
	press(m, "\r\x1b[B\r")
	if m.set.RefreshSeconds != 5 || !m.statusE || !strings.Contains(m.status, "for this session only") {
		t.Errorf("the change holds for the session and the failure is said: %+v %q", m.set, m.status)
	}
}

func TestBusyLineStaysWhileAnActionRuns(t *testing.T) {
	m := testModel()
	if a := press(m, "p"); a == nil { // pause the running VM: no question
		t.Fatal("pause should start at once")
	}
	if out := plainRender(m); !strings.Contains(out, "/ Pausing web...") || !m.spinShown {
		t.Fatalf("a running action shows the mark:\n%s", out)
	}
	m.spin++
	if out := plainRender(m); !strings.Contains(out, "- Pausing web...") {
		t.Errorf("the mark turns:\n%s", out)
	}
	// Long after the message time, the line still says what is running, and for how long.
	m.busyAt = time.Now().Add(-75 * time.Second)
	m.statusAt = m.busyAt
	m.now = time.Now()
	if out := plainRender(m); !strings.Contains(out, "Pausing web...  1m15s") {
		t.Errorf("a long action keeps its line:\n%s", out)
	}
	// With the indicator off the text stays, without the mark.
	m.set.Activity = "off"
	if out := plainRender(m); !strings.Contains(out, " Pausing web...") || strings.Contains(out, "- Pausing") || m.spinShown {
		t.Errorf("indicator off:\n%s", out)
	}
	m.set.Activity = ""
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: helperipc.OpPause, Name: "web"}, Done: "Paused web"}, resp: &helperipc.Response{}})
	if out := plainRender(m); strings.Contains(out, "Pausing") || !strings.Contains(out, "Paused web") || m.spinShown {
		t.Errorf("the result replaces the line:\n%s", out)
	}
}

func TestLoadingShowsTheMark(t *testing.T) {
	m := &dashModel{w: 100, h: 20, now: time.Unix(1000, 0)}
	if out := plainRender(m); !strings.Contains(out, "/ Loading...") || !m.spinShown {
		t.Errorf("a list that has not arrived shows the mark:\n%s", out)
	}
	m = testModel()
	if plainRender(m); m.spinShown {
		t.Error("an idle screen has nothing to animate")
	}
}

func TestTabsFitEightyColumns(t *testing.T) {
	m := testModel()
	m.w = 80
	line := strings.Split(plainRender(m), "\n")[1]
	if !strings.Contains(line, "7 Settings") || !strings.Contains(line, "[2 Machines]") || !strings.Contains(line, "1 Home") {
		t.Errorf("every tab shows at 80 columns: %q", line)
	}
}

func TestMoreSettingsRoundTripAndStrictness(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dashboard.json")
	want := dashSettings{StartScreen: "host", AfterStart: "list", IdleLockMinutes: 15, Sort: "uptime", Clock: "12"}
	if err := saveDashSettings(path, want); err != nil {
		t.Fatal(err)
	}
	if got, err := loadDashSettings(path); err != nil || got != want {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	for _, bad := range []string{`{"start_screen":"settings"}`, `{"start_screen":"Host"}`, `{"after_start":"logs"}`, `{"idle_lock_minutes":7}`, `{"sort":"cpu"}`, `{"clock":"24"}`} {
		os.WriteFile(path, []byte(bad), 0o600)
		if got, err := loadDashSettings(path); err == nil || got != (dashSettings{}) {
			t.Errorf("%s: want the defaults and an error, got %+v %v", bad, got, err)
		}
	}
	if g := want.startScreen(); g != screenHost {
		t.Errorf("start screen %d", g)
	}
}

func TestAfterStartStaysOnTheList(t *testing.T) {
	started := dashResult{act: app.DashAction{Req: helperipc.Request{Op: helperipc.OpStart}, Done: "Started new"},
		resp: &helperipc.Response{VMs: []helperipc.VMInfo{{Name: "new"}}}}
	m := testModel()
	if a := m.result(started); m.mode != modeLogs || a == nil || a.Req.Op != helperipc.OpLogs {
		t.Fatalf("by default a start opens the console: mode %v", m.mode)
	}
	m = testModel()
	m.set.AfterStart = "list"
	if a := m.result(started); m.mode != modeList || a == nil || a.Req.Op != helperipc.OpList || m.status != "Started new" {
		t.Fatalf("with List the dashboard stays: mode %v %q", m.mode, m.status)
	}
}

func TestIdleLock(t *testing.T) {
	m := testModel()
	m.set.IdleLockMinutes = 5
	m.lastKey = time.Now().Add(-4 * time.Minute)
	if m.checkIdle(time.Now()); m.idleLocked || m.readOnly {
		t.Fatal("locked too early")
	}
	// A question left open is dropped when the lock comes.
	press(m, "s")
	if m.mode != modeConfirm {
		t.Fatalf("mode %v", m.mode)
	}
	m.lastKey = time.Now().Add(-6 * time.Minute)
	m.checkIdle(time.Now())
	if !m.idleLocked || !m.readOnly || m.mode != modeList || m.confirm != nil {
		t.Fatalf("after 6 minutes: locked %v read-only %v mode %v", m.idleLocked, m.readOnly, m.mode)
	}
	out := plainRender(m)
	if !strings.Contains(out, "READ ONLY (IDLE)") || !strings.Contains(out, "u Resume Editing") {
		t.Errorf("the lock shows in the header and the key line:\n%s", out)
	}
	if a := press(m, "p"); a != nil || !strings.Contains(m.status, "Press u to resume editing") {
		t.Errorf("a change while locked: %v %q", a, m.status)
	}
	press(m, "\x1b[B") // moving about does not unlock
	if !m.idleLocked {
		t.Error("an arrow key unlocked the dashboard")
	}
	press(m, "u")
	if m.idleLocked || m.readOnly || m.status != "Editing resumed" {
		t.Errorf("u unlocks: %v %v %q", m.idleLocked, m.readOnly, m.status)
	}
	if a := press(m, "p"); a == nil {
		t.Error("changes work again")
	}
	// A typed secret does not outlive the lock.
	m = testModel()
	m.set.IdleLockMinutes = 5
	m.mode, m.in = modeInput, secretEntry{buf: []byte("hunter2"), back: modeSecrets}
	m.lastKey = time.Now().Add(-time.Hour)
	m.checkIdle(time.Now())
	if m.mode != modeSecrets || len(m.in.buf) != 0 {
		t.Errorf("a half-typed secret was kept: mode %v %q", m.mode, m.in.buf)
	}
}

func TestMachinesOrder(t *testing.T) {
	names := func(m *dashModel) string {
		var s []string
		for _, v := range m.vms {
			s = append(s, v.Name)
		}
		return strings.Join(s, " ")
	}
	m := testModel()
	m.allVMs[0].Started, m.allVMs[1].Started = 950, 900 // web started after gpu
	for sortBy, want := range map[string]string{"": "web gpu old", "name": "gpu old web", "state": "web gpu old", "uptime": "gpu web old"} {
		m.set.Sort = sortBy
		m.applySettings()
		if got := names(m); got != want {
			t.Errorf("order %q: %s, want %s", sortBy, got, want)
		}
	}
	// The selection follows the VM, not the row.
	m.set.Sort = ""
	m.applySettings()
	m.sel = 0 // web
	m.set.Sort = "name"
	m.applySettings()
	if v, _ := m.selected(); v.Name != "web" {
		t.Errorf("selection moved to %s", v.Name)
	}
}

func TestClock(t *testing.T) {
	at := time.Date(2026, 11, 12, 18, 5, 9, 0, time.UTC)
	if a, b := (dashSettings{}).clock(at), (dashSettings{Clock: "12"}).clock(at); a != "18:05:09" || b != "6:05:09 PM" {
		t.Errorf("clock: %q %q", a, b)
	}
	m := testModel()
	m.w, m.set.Clock, m.listAt = 120, "12", at
	if line := strings.Split(plainRender(m), "\n")[0]; !strings.HasSuffix(strings.TrimRight(line, " "), "Refreshed 6:05:09 PM") {
		t.Errorf("header: %q", line)
	}
}

func TestStartScreenChoicesLeaveOutSettings(t *testing.T) {
	for _, r := range settingRows {
		if r.name != "Startup Screen" {
			continue
		}
		if len(r.choices) != numScreens-1 || r.choices[1].label != "Machines" || r.choices[1].note != "Default" {
			t.Errorf("choices: %+v", r.choices)
		}
		for _, c := range r.choices {
			if c.label == "Settings" || c.label == "Controls" {
				t.Error(c.label + " offered as a start screen")
			}
		}
		return
	}
	t.Error("no Start screen setting")
}

func TestThemes(t *testing.T) {
	if len(palettes) != 12 {
		t.Fatalf("%d themes", len(palettes))
	}
	seen := map[string]bool{}
	for _, p := range palettes {
		if seen[p.name] || p.name == "" {
			t.Errorf("theme name %q is empty or twice in the list", p.name)
		}
		seen[p.name] = true
		if contrast(p.fg, p.bg) < 3 {
			t.Errorf("%s: its text cannot be read on its background (%.1f)", p.name, contrast(p.fg, p.bg))
		}
		if p.light != (luminance(p.bg) > 0.5) {
			t.Errorf("%s: marked light=%v but its background says otherwise", p.name, p.light)
		}
		if got := themeAt(themeIndex(p.name)); got != p.name && !(p.name == defaultTheme && got == "") {
			t.Errorf("%s reads back as %q", p.name, got)
		}
	}
	if got := themeAt(themeIndex(themeTerminal)); got != themeTerminal {
		t.Errorf("Terminal reads back as %q", got)
	}
	if (dashSettings{Theme: "Nord"}).valid() != nil || (dashSettings{Theme: themeTerminal}).valid() != nil || (dashSettings{Theme: "nord"}).valid() == nil {
		t.Error("only a known theme, spelled as listed, is accepted")
	}
}

func TestThemedScreen(t *testing.T) {
	m := testModel()
	m.color = true
	m.set.Theme = themeTerminal
	plainOut := m.render()
	if got := m.themed(plainOut); got != plainOut {
		t.Error("with explicit Terminal theme the screen is not touched")
	}
	m.set.Theme = "Dracula"
	p, _ := paletteOf("Dracula")
	base := bgCode(p.bg) + fgCode(p.fg)
	got := m.themed(plainOut)
	if !strings.HasPrefix(got, base) {
		t.Errorf("the screen starts in the theme's colours: %q", got[:40])
	}
	// No colour of the terminal's own is left, and every reset goes back to the theme.
	if regexp.MustCompile("\x1b\\[(3[0-7]|9[0-7])m").MatchString(got) {
		t.Error("a terminal colour is left on the themed screen")
	}
	if n, with := strings.Count(got, term.AnsiOff), strings.Count(got, term.AnsiOff+base); n == 0 || n != with {
		t.Errorf("%d resets, %d followed by the theme's colours", n, with)
	}
	// The text itself is the same.
	sgr := regexp.MustCompile("\x1b\\[[0-9;]*m")
	rows, was := strings.Split(sgr.ReplaceAllString(got, ""), "\n"), strings.Split(sgr.ReplaceAllString(plainOut, ""), "\n")
	for i := range was {
		if strings.TrimRight(rows[i], " ") != strings.TrimRight(was[i], " ") {
			t.Errorf("the theme changed row %d: %q", i, rows[i])
		}
		if n := len([]rune(rows[i])); n != m.w {
			t.Errorf("row %d is %d wide, not the window's %d, so the background has a gap", i, n, m.w)
		}
	}
	// A terminal that asked for no colour gets none.
	m.color = false
	if out := m.render(); m.themed(out) != out {
		t.Error("a theme was drawn without colour")
	}
}

func TestThemeColoursStayReadable(t *testing.T) {
	for _, p := range palettes {
		_, rep := themeCodes(p, depthTrue)
		// Names are drawn in bright white, labels in bright blue, keys in bright cyan.
		for _, code := range []string{term.AnsiBrightWhite, term.AnsiBrightBlue, term.AnsiBrightCyan, "\033[30m"} {
			out := rep.Replace(code)
			var r, g, b uint32
			if _, err := fmt.Sscanf(out, "\033[38;2;%d;%d;%dm", &r, &g, &b); err != nil {
				t.Fatalf("%s: %q", p.name, out)
			}
			if c := contrast(r<<16|g<<8|b, p.bg); c < minContrast {
				t.Errorf("%s: %q is drawn with contrast %.1f", p.name, code, c)
			}
		}
	}
}

func TestThemeListShowsEachThemeBeforeItIsChosen(t *testing.T) {
	m := testModel()
	m.color = true
	var saved []dashSettings
	m.saveSettings = func(s dashSettings) error { saved = append(saved, s); return nil }
	onSetting(t, m, "Theme")
	press(m, "\r")
	if m.mode != modeMenu || m.themeName() != defaultTheme || len(m.menu.items) != 13 {
		t.Fatalf("the list opens on the default theme: mode %v %q %d", m.mode, m.themeName(), len(m.menu.items))
	}
	press(m, "\x1b[B\x1b[B") // move to Terminal
	if m.themeName() != "" || m.set.Theme != "" || len(saved) != 0 {
		t.Fatalf("moving previews Terminal without choosing it: %q %q", m.themeName(), m.set.Theme)
	}
	press(m, "\x1b") // Esc: back to Scuro Dark
	if m.mode != modeSettings || m.themeName() != defaultTheme {
		t.Fatalf("Esc keeps the old theme: %q", m.themeName())
	}
	press(m, "\r\x1b[B\r") // choose Scuro Light
	if m.set.Theme != "Scuro Light" || m.themeName() != "Scuro Light" || len(saved) != 1 || m.status != "Theme: Scuro Light" {
		t.Fatalf("Enter chooses: %q %q", m.set.Theme, m.status)
	}
	// Another list does not inherit the preview.
	onSetting(t, m, "Time Format")
	press(m, "\r")
	if m.themeName() != "Scuro Light" {
		t.Errorf("the Clock list changed the theme to %q", m.themeName())
	}
}

func TestDefaultThemeAndExplicitTerminalPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dashboard.json")

	// 1. Fresh install (missing config) defaults to Scuro Dark on truecolor & 256-color,
	// falls back to Terminal on 16-color / Linux console, and disables colors under NO_COLOR.
	fresh, err := loadDashSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		color  bool
		depth  int
		wantOn bool
		want   string
	}{
		{"truecolor", true, depthTrue, true, defaultTheme},
		{"256color", true, depth256, true, defaultTheme},
		{"linux-16color", true, depth16, false, defaultTheme},
		{"no-color", false, depthTrue, false, defaultTheme},
	} {
		m := testModel()
		m.set = fresh
		m.color, m.depth = tc.color, tc.depth
		if m.themeName() != tc.want || m.themeOn() != tc.wantOn {
			t.Errorf("%s: themeName=%q themeOn=%v, want %q %v", tc.name, m.themeName(), m.themeOn(), tc.want, tc.wantOn)
		}
	}

	// 2. Explicit Terminal selection persists as "Terminal" and stays unthemed on reload.
	termSet := dashSettings{Theme: themeTerminal}
	if err := saveDashSettings(path, termSet); err != nil {
		t.Fatal(err)
	}
	reloaded, err := loadDashSettings(path)
	if err != nil || reloaded.Theme != themeTerminal {
		t.Fatalf("explicit Terminal reload = (%+v, %v)", reloaded, err)
	}
	m := testModel()
	m.set, m.color, m.depth = reloaded, true, depthTrue
	if m.themeOn() || m.themeName() != "" {
		t.Errorf("explicit Terminal should keep theme off: name=%q on=%v", m.themeName(), m.themeOn())
	}

	// 3. Existing saved theme ("Nord") stays preserved.
	if err := saveDashSettings(path, dashSettings{Theme: "Nord"}); err != nil {
		t.Fatal(err)
	}
	nord, err := loadDashSettings(path)
	if err != nil || nord.Theme != "Nord" {
		t.Fatalf("saved Nord reload = (%+v, %v)", nord, err)
	}
}

func TestHelpFitsTheScreenItWasOpenedFrom(t *testing.T) {
	for topic, rows := range helpTopics {
		for _, e := range rows {
			if e.group == "" || e.keys == "" || e.action == "" || e.desc == "" || strings.HasSuffix(e.desc, ".") {
				t.Errorf("%s: incomplete help row %+v", topic, e)
			}
		}
	}
	for g, name := range screenNames {
		if len(helpTopics[name]) == 0 {
			t.Errorf("no help for the %s screen", name)
		}
		m := testModel()
		m.w, m.h = 140, 50
		m.gotoScreen(g)
		from := m.mode
		press(m, "?")
		out := plainRender(m)
		if m.mode != modeHelp || !strings.Contains(out, "Keys for "+name) || !strings.Contains(out, "["+screenKey(g)+" "+name+"]") {
			t.Errorf("? on %s: mode %v\n%s", name, m.mode, out)
		}
		for _, want := range []string{"DESCRIPTION", "General", "Quit"} {
			if !strings.Contains(out, want) {
				t.Errorf("help of %s lacks %q", name, want)
			}
		}
		press(m, "x")
		if m.mode != from {
			t.Errorf("a key closes the help of %s and returns: mode %v, want %v", name, m.mode, from)
		}
	}
	// A small window scrolls instead of cutting the list off.
	m := testModel()
	m.w, m.h = 100, 12
	press(m, "?")
	if out := plainRender(m); strings.Contains(out, "Quit") {
		t.Fatalf("the last row shows without scrolling in 12 rows:\n%s", out)
	}
	press(m, "\x1b[F") // End
	if out := plainRender(m); m.mode != modeHelp || !strings.Contains(out, "Leave the Dashboard") {
		t.Errorf("End shows the last rows:\n%s", out)
	}
}

func TestRemovedThemeFallsBackToTheTerminalColours(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dashboard.json")
	if err := os.WriteFile(path, []byte(`{"theme": "Synthwave 84"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadDashSettings(path)
	if err != nil || got.Theme != themeTerminal {
		t.Fatalf("theme %q, err %v", got.Theme, err)
	}
}

// TestEveryThemeSlotReaches45: all sixteen colours and the foreground of
// every theme reach 4.5:1 on its background, in 24-bit colour and after
// rounding to the 256-colour table.
func TestEveryThemeSlotReaches45(t *testing.T) {
	for _, p := range palettes {
		for _, depth := range []int{depthTrue, depth256} {
			base, rep := themeCodes(p, depth)
			bg := p.bg
			if depth == depth256 {
				bg = rgb256(color256(p.bg))
			}
			codes := []string{}
			for i := 0; i < 8; i++ {
				codes = append(codes, fmt.Sprintf("\033[%dm", 30+i), fmt.Sprintf("\033[%dm", 90+i))
			}
			outs := []string{strings.TrimPrefix(base, bgCode(p.bg))}
			if depth == depth256 {
				outs[0] = base[strings.Index(base[1:], "\033")+1:]
			}
			for _, c := range codes {
				outs = append(outs, rep.Replace(c))
			}
			for _, out := range outs {
				var col uint32
				var r, g, b uint32
				var n int
				if _, err := fmt.Sscanf(out, "\033[38;2;%d;%d;%dm", &r, &g, &b); err == nil {
					col = r<<16 | g<<8 | b
				} else if _, err := fmt.Sscanf(out, "\033[38;5;%dm", &n); err == nil {
					col = rgb256(n)
				} else {
					t.Fatalf("%s: %q", p.name, out)
				}
				if c := contrast(col, bg); c < 4.5 {
					t.Errorf("%s at depth %d: %q has contrast %.2f", p.name, depth, out, c)
				}
			}
		}
	}
}

func TestThemePalette(t *testing.T) {
	for _, depth := range []int{depthTrue, depth256} {
		for _, p := range palettes {
			for _, c := range append(p.c[:], p.fg) {
				x, b := readable(c, p.bg, depth), p.bg
				if depth == depth256 {
					x, b = rgb256(color256(x)), rgb256(color256(b))
				}
				if contrast(x, b) < 4.5 {
					t.Errorf("low contrast %s %x", p.name, c)
				}
			}
		}
	}
}
