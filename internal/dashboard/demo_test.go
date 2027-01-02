package dashboard

// The website's dashboard demo is made here, from the real dashboard: the
// sample host of demo_fixture_test.go answers every read, and the screens
// that a visitor can reach with the keys below are drawn at two sizes. The
// frames file is checked like any generated file:
//
//	go test ./internal/dashboard -update
//
// writes it again after a change to what the dashboard draws. The website's
// tools/build-docs.py copies it into the site, and site/tui.js only plays it.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

const demoFile = "testdata/demo-frames.json"

// demoSizes are the terminal sizes the demo is drawn at: one for a wide
// window and one for a phone.
var demoSizes = []struct {
	name string
	w, h int
}{{"wide", 100, 26}, {"narrow", 60, 28}}

// demoKeys are the keys a visitor can press, by the name a browser gives
// them, with what the dashboard reads for each.
var demoKeys = []struct{ name, seq string }{
	{"1", "1"}, {"2", "2"}, {"3", "3"}, {"4", "4"}, {"5", "5"}, {"6", "6"}, {"7", "7"},
	{"ArrowDown", "\x1b[B"}, {"ArrowUp", "\x1b[A"}, {"ArrowRight", "]"}, {"ArrowLeft", "["},
	{"Enter", "\r"}, {"Escape", "\x1b"}, {"?", "?"}, {"a", "a"}, {"i", "i"}, {"p", "p"}, {"m", "m"}, {"!", "!"},
	{"n", "n"}, {"w", "w"},
}

// demoTour is the key path the demo plays by itself, with how long each
// screen stays, in milliseconds.
var demoTour = []struct {
	key  string
	wait int
}{
	{"2", 2600}, {"ArrowDown", 1500}, {"Enter", 3200}, {"ArrowRight", 2600}, {"ArrowRight", 3000}, {"Escape", 1400},
	// New VM: the form comes filled in. One setting changes, the vCPUs,
	// and Esc goes back to Machines. The demo never creates a VM.
	{"n", 3800}, {"ArrowUp", 450}, {"ArrowUp", 450}, {"ArrowUp", 450}, {"ArrowUp", 450}, {"ArrowUp", 900},
	{"Enter", 1800}, {"ArrowDown", 900}, {"Enter", 1600}, {"ArrowDown", 900}, {"Enter", 3200}, {"Escape", 1400},
	{"3", 3200}, {"5", 1600}, {"ArrowRight", 1300}, {"ArrowRight", 3200}, {"6", 3000}, {"4", 3000}, {"1", 3200},
}

// demoLimit is the most screens the demo holds; a change that makes more
// reachable stops at it rather than growing the website without end.
const demoLimit = 420

// demoState is one demo session: the model and the key path that made it.
type demoState struct {
	m    *dashModel
	path []string
}

type demoHost struct {
	t   *testing.T
	vms []demoVM
	be  app.Backend
	// files keeps the reads of the demo home's files: they never change,
	// and the walk asks for them thousands of times.
	mu    sync.Mutex
	files map[string]dashResult
}

// read answers a read of the dashboard, from files only once.
func (d *demoHost) read(a app.DashAction) dashResult {
	switch a.Req.Op {
	case opPolicyScan, opReport, opProjects, helperipc.OpInfo:
	default:
		return demoRead(a, d.vms, d.be)
	}
	k := a.Req.Op + "|" + a.Req.Name + "|" + strings.Join(a.Argv, " ")
	d.mu.Lock()
	r, ok := d.files[k]
	if !ok {
		r = demoRead(a, d.vms, d.be)
		d.files[k] = r
	}
	d.mu.Unlock()
	// A new copy of each list, so no session changes another's.
	r.act = a
	r.pol, r.live, r.polIssues = slices.Clone(r.pol), slices.Clone(r.live), slices.Clone(r.polIssues)
	r.projects, r.projectIssues = slices.Clone(r.projects), slices.Clone(r.projectIssues)
	if r.rep != nil {
		rep := *r.rep
		r.rep = &rep
	}
	if r.resp != nil {
		resp := *r.resp
		r.resp = &resp
	}
	return r
}

// TestMain sets the time zone of the frames before the first test. A test cannot
// set it, because a timer of an earlier test can read it at the same time.
func TestMain(m *testing.M) {
	time.Local = time.UTC
	os.Exit(m.Run())
}

func newDemoHost(t *testing.T) *demoHost {
	vms := demoVMs()
	demoHome(t, vms)
	lookup := app.LookupUser
	app.LookupUser = func(uid string) (*user.User, error) {
		if uid == "1000" {
			return &user.User{Uid: uid, Username: "demo"}, nil
		}
		return nil, user.UnknownUserIdError(0)
	}
	t.Cleanup(func() { app.LookupUser = lookup })
	keys := loginKeys
	loginKeys = func() []string { return []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemoKeyOnly demo@workstation"} }
	t.Cleanup(func() { loginKeys = keys })
	return &demoHost{t: t, vms: vms, be: demoBackend(vms), files: map[string]dashResult{}}
}

// feed gives the model the answer to a read, and to the reads that answer
// asks for in turn. It reports false for an action that would change
// something: the demo goes no further than the question before it.
func (d *demoHost) feed(m *dashModel, a *app.DashAction) bool {
	for i := 0; a != nil; i++ {
		if !readOps[a.Req.Op] || i > 20 {
			return false
		}
		a = m.result(d.read(*a))
	}
	return true
}

// open makes a session at size w×h and plays the keys in path. It reports
// false when a key in path asks for a change.
func (d *demoHost) open(w, h int, path []string) (*dashModel, bool) {
	// The sample user is not root, whoever runs the test: the frames must
	// not depend on the account (see admin).
	m := &dashModel{color: true, now: demoNow, w: w, h: h, depth: depthTrue, fine: true, hostName: "workstation", userName: "demo",
		admin: false, clock: func() time.Time { return demoNow }}
	m.lastKey = demoNow
	if !d.feed(m, m.begin()) {
		d.t.Fatal("the first screen asks for a change")
	}
	d.history(m)
	d.poll(m)
	for _, k := range path {
		if !d.press(m, k) {
			return m, false
		}
	}
	return m, true
}

// history is what the session saw before the demo starts, for Activity: a
// VM started here, another one paused elsewhere and a forward opened.
func (d *demoHost) history(m *dashModel) {
	at := func(ago time.Duration) { m.clock = func() time.Time { return demoNow.Add(-ago) } }
	defer at(0)
	at(26 * time.Minute)
	start, _ := app.ChangeStartSaved("web-preview").Dash()
	m.result(dashResult{act: start, resp: &helperipc.Response{}})
	var before, now []helperipc.VMInfo
	for _, v := range d.vms {
		now = append(now, v.info)
		if v.info.Name == "ci-runner" {
			v.info.State = helperipc.StateRunning
		}
		before = append(before, v.info)
	}
	at(18 * time.Minute)
	m.observeVMs(before, true)
	at(15 * time.Minute)
	m.observeVMs(now, true)
	at(9 * time.Minute)
	fwd := app.DashAction{Req: helperipc.Request{Op: opForwardOpen}, Argv: []string{"llm-service", "8080"}, Local: true,
		Busy: "opening the forward", Done: "Opened the forward to llm-service port 8080"}
	m.result(dashResult{act: fwd, resp: &helperipc.Response{}})
}

func (d *demoHost) poll(m *dashModel) {
	if name, instance := m.liveTarget(); instance != "" {
		i := slices.IndexFunc(d.vms, func(v demoVM) bool { return v.info.Name == name })
		d.feed(m, m.liveNews(demoLive(d.vms[i])))
	}
	for _, a := range m.pollActions() {
		d.feed(m, &a)
	}
	for k := range m.readAt {
		m.readAt[k] = demoNow
	}
}

func demoSeq(name string) string {
	for _, k := range demoKeys {
		if k.name == name {
			return k.seq
		}
	}
	panic("no demo key " + name)
}

func (d *demoHost) press(m *dashModel, name string) bool {
	for _, k := range parseKeys([]byte(demoSeq(name))) {
		if !d.feed(m, m.key(k)) {
			return false
		}
	}
	if m.quit || m.terminal != nil {
		return false
	}
	d.poll(m)
	return true
}

// demoSession is one demo state, drawn at every size: a model for each, and
// the key path that made them.
type demoSession struct {
	ms   []*dashModel
	path []string
}

// demoMarks is a theme with marks in place of colours: 200 to 203 are the
// surfaces, 210 the surface's own foreground and 211 its muted one. The
// sixteen colours keep their codes. A frame drawn with it fits every theme.
var demoMarks = func() themeSet {
	ts := themeSet{depth: depthTrue}
	for i := range ts.s {
		st := &ts.s[i]
		st.bgCode, st.fgCode = fmt.Sprintf("\033[%dm", 200+i), "\033[210m"
		st.base = st.bgCode + st.fgCode
		st.mutedCode, st.accentCode = "\033[211m", term.AnsiBrightBlue
		pairs := []string{term.AnsiOff, term.AnsiOff + st.base}
		if surfaceRole(i) != surfCanvas {
			pairs = append(pairs, term.AnsiDim, st.mutedCode)
		}
		st.rep = strings.NewReplacer(pairs...)
	}
	return ts
}()

// demoDraw draws the screen as the dashboard does, with the marks of
// demoMarks for the colours of its theme.
func demoDraw(m *dashModel) string {
	ts := demoMarks
	ts.name = m.themeName()
	m.themeCache = &ts
	return m.themed(m.render())
}

func (d *demoHost) session(path []string) (*demoSession, bool) {
	s := &demoSession{path: path}
	for _, z := range demoSizes {
		m, ok := d.open(z.w, z.h, path)
		if !ok {
			return nil, false
		}
		s.ms = append(s.ms, m)
	}
	return s, true
}

// key identifies what a session shows: its screens at every size, and the
// theme it is trying.
func (s *demoSession) key() string {
	var b strings.Builder
	for _, m := range s.ms {
		b.WriteString(demoDraw(m))
		b.WriteString("\x00")
	}
	return b.String() + demoPreview(s.ms[0])
}

// demoPreview is the theme a session tries on the Theme list, or "".
func demoPreview(m *dashModel) string {
	if m.themeTry && m.mode == modeMenu {
		return m.themeHover
	}
	return ""
}

// demoSettingsMoved reports a change of a setting other than the theme: the
// demo does not offer it, as every screen after it would be drawn again.
func demoSettingsMoved(a, b dashSettings) bool {
	a.Theme, b.Theme = "", ""
	return a != b
}

// The frames file. Lines are kept once and named by number; a style is a
// list of class names: b (bold), d (dim), i (italic), u (underline), r
// (reverse), m (muted), fN and gN (colour N of 16, foreground and
// background), and sN (surface N of the theme, without it the canvas).
type demoFrames struct {
	Note     string         `json:"note"`
	Sizes    []demoSize     `json:"sizes"`
	Styles   []string       `json:"styles"`
	Lines    [][][2]any     `json:"lines"`
	Frames   []demoFrame    `json:"frames"`
	Anchors  map[string]int `json:"anchors"`
	Tour     [][2]any       `json:"tour"`
	Palettes []demoPalette  `json:"palettes"`
	Theme    string         `json:"theme"`
	lineIDs  map[string]int `json:"-"`
	styleIDs map[string]int `json:"-"`
}

type demoSize struct {
	Name string `json:"name"`
	Cols int    `json:"cols"`
	Rows int    `json:"rows"`
}

type demoFrame struct {
	// Screens are the frame's lines at each size, by number.
	Screens [][]int `json:"screens"`
	// Keys are where each key leads: a frame number, and for a key that
	// chooses a theme, the theme's name too.
	Keys map[string]any `json:"keys"`
	// Preview is the theme the frame tries on the Theme list.
	Preview string `json:"preview,omitempty"`
	// Screen is the number of the frame's screen, 1 to 7, and Place where
	// it is, as the dashboard says it: "Machines › All › web › Overview".
	Screen int    `json:"screen"`
	Place  string `json:"place"`
}

type demoPalette struct {
	Name  string `json:"name"`
	Light bool   `json:"light,omitempty"`
	// Surfaces are the canvas, the bars, the selection and the insets.
	Surfaces []demoSurface `json:"surfaces"`
}

type demoSurface struct {
	BG     string   `json:"bg"`
	FG     string   `json:"fg"`
	Muted  string   `json:"muted"`
	Colors []string `json:"colors"`
}

func (f *demoFrames) style(st []string) int {
	k := strings.Join(st, " ")
	if id, ok := f.styleIDs[k]; ok {
		return id
	}
	f.styleIDs[k] = len(f.Styles)
	f.Styles = append(f.Styles, k)
	return f.styleIDs[k]
}

// line keeps one drawn line: its text split where the style changes.
func (f *demoFrames) line(drawn string) int {
	if id, ok := f.lineIDs[drawn]; ok {
		return id
	}
	segs := [][2]any{}
	var text strings.Builder
	cur := 0
	state := map[string]bool{}
	fg, bg, surface := "", "", ""
	flush := func() {
		if text.Len() > 0 {
			segs = append(segs, [2]any{text.String(), cur})
			text.Reset()
		}
	}
	for i := 0; i < len(drawn); {
		if strings.HasPrefix(drawn[i:], "\033[") {
			end := strings.IndexByte(drawn[i:], 'm')
			if end < 0 {
				panic(fmt.Sprintf("unfinished escape in %q", drawn))
			}
			for _, p := range strings.Split(drawn[i+2:i+end], ";") {
				n, _ := strconv.Atoi(p)
				switch {
				case n == 0:
					state, fg, bg, surface = map[string]bool{}, "", "", ""
				case n == 1:
					state["b"] = true
				case n == 2:
					state["d"] = true
				case n == 3:
					state["i"] = true
				case n == 4:
					state["u"] = true
				case n == 7:
					state["r"] = true
				case n == 22:
					delete(state, "b")
					delete(state, "d")
				case n == 23:
					delete(state, "i")
				case n == 24:
					delete(state, "u")
				case n == 27:
					delete(state, "r")
				case n >= 30 && n <= 37:
					fg = "f" + strconv.Itoa(n-30)
				case n == 39:
					fg = ""
				case n >= 40 && n <= 47:
					bg = "g" + strconv.Itoa(n-40)
				case n == 49:
					bg = ""
				case n >= 90 && n <= 97:
					fg = "f" + strconv.Itoa(n-90+8)
				case n >= 100 && n <= 107:
					bg = "g" + strconv.Itoa(n-100+8)
				case n == 200:
					surface = ""
				case n > 200 && n < 200+int(numSurfaces):
					surface = "s" + strconv.Itoa(n-200)
				case n == 210:
					fg = ""
				case n == 211:
					fg = "m"
				default:
					panic(fmt.Sprintf("the demo cannot draw style %d", n))
				}
			}
			var st []string
			for _, k := range []string{"b", "d", "i", "u", "r"} {
				if state[k] {
					st = append(st, k)
				}
			}
			if fg != "" {
				st = append(st, fg)
			}
			if bg != "" {
				st = append(st, bg)
			}
			if surface != "" {
				st = append(st, surface)
			}
			if id := f.style(st); id != cur {
				flush()
				cur = id
			}
			i += end + 1
			continue
		}
		text.WriteByte(drawn[i])
		i++
	}
	flush()
	f.lineIDs[drawn] = len(f.Lines)
	f.Lines = append(f.Lines, segs)
	return f.lineIDs[drawn]
}

func demoHex(c uint32) string { return fmt.Sprintf("#%06x", c) }

// makeDemo walks the dashboard from its first screen with every demo key,
// breadth first, and keeps each screen it reaches once.
func makeDemo(t *testing.T, limit int) *demoFrames {
	d := newDemoHost(t)
	f := &demoFrames{
		Note:     "Made by go test ./internal/dashboard -update from the dashboard of Scuro. Do not edit.",
		Anchors:  map[string]int{},
		lineIDs:  map[string]int{},
		styleIDs: map[string]int{},
		Theme:    defaultTheme,
	}
	f.style(nil)
	for _, z := range demoSizes {
		f.Sizes = append(f.Sizes, demoSize{z.name, z.w, z.h})
	}
	for _, p := range palettes {
		dp := demoPalette{Name: p.name, Light: p.light}
		for _, st := range buildThemeSet(p, depthTrue).s {
			ds := demoSurface{BG: demoHex(st.bg), FG: demoHex(st.fg), Muted: demoHex(st.muted)}
			for _, c := range st.colors {
				ds.Colors = append(ds.Colors, demoHex(c))
			}
			dp.Surfaces = append(dp.Surfaces, ds)
		}
		f.Palettes = append(f.Palettes, dp)
	}
	first, ok := d.session(nil)
	if !ok {
		t.Fatal("the first screen asks for a change")
	}
	ids := map[string]int{first.key(): 0}
	queue := []*demoSession{first}
	add := func(s *demoSession) {
		g, _ := s.ms[0].place()
		fr := demoFrame{Keys: map[string]any{}, Preview: demoPreview(s.ms[0]), Screen: g + 1, Place: s.ms[0].position()}
		for _, m := range s.ms {
			var screen []int
			for _, l := range strings.Split(demoDraw(m), "\n") {
				screen = append(screen, f.line(l))
			}
			fr.Screens = append(fr.Screens, screen)
		}
		f.Frames = append(f.Frames, fr)
	}
	add(first)
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		from := ids[s.key()]
		// The keys are tried side by side; what they lead to is taken in
		// the order of demoKeys, so the file is the same on every run.
		type step struct {
			next *demoSession
			key  string
		}
		steps := make([]step, len(demoKeys))
		var wg sync.WaitGroup
		for i, k := range demoKeys {
			wg.Add(1)
			go func() {
				defer wg.Done()
				path := append(append([]string(nil), s.path...), k.name)
				if next, ok := d.session(path); ok && !demoSettingsMoved(s.ms[0].set, next.ms[0].set) {
					steps[i] = step{next, next.key()}
				}
			}()
		}
		wg.Wait()
		for i, k := range demoKeys {
			next := steps[i].next
			if next == nil {
				continue
			}
			id, seen := ids[steps[i].key]
			if !seen {
				if len(f.Frames) >= limit {
					continue
				}
				id = len(f.Frames)
				ids[steps[i].key] = id
				add(next)
				queue = append(queue, next)
			}
			if id == from {
				continue
			}
			if th := next.ms[0].set.Theme; th != s.ms[0].set.Theme {
				name := th
				if name == "" {
					name = defaultTheme
				}
				f.Frames[from].Keys[k.name] = []any{id, name}
			} else {
				f.Frames[from].Keys[k.name] = id
			}
		}
	}
	// The tour's screens are kept past the limit too, so that the demo
	// plays it to the end, with keys to the screens kept.
	var path []string
	prev, kept := 0, []*demoSession{}
	for _, step := range demoTour {
		path = append(path, step.key)
		s, ok := d.session(path)
		if !ok {
			t.Fatalf("tour key %s after %v asks for a change", step.key, path[:len(path)-1])
		}
		id, seen := ids[s.key()]
		if !seen {
			id = len(f.Frames)
			ids[s.key()] = id
			add(s)
			kept = append(kept, s)
		}
		if id != prev {
			f.Frames[prev].Keys[step.key] = id
		}
		prev = id
	}
	for _, s := range kept {
		from := ids[s.key()]
		for _, k := range demoKeys {
			if _, set := f.Frames[from].Keys[k.name]; set {
				continue
			}
			next, ok := d.session(append(slices.Clone(s.path), k.name))
			if !ok || demoSettingsMoved(s.ms[0].set, next.ms[0].set) {
				continue
			}
			if id, seen := ids[next.key()]; seen && id != from {
				f.Frames[from].Keys[k.name] = id
			}
		}
	}
	// Anchors: each screen and section, for links on the website.
	for g := range screenSections {
		for sec := range screenSections[g] {
			path := []string{strconv.Itoa(g + 1)}
			for i := 0; i < sec; i++ {
				path = append(path, "ArrowRight")
			}
			s, ok := d.session(path)
			if !ok {
				t.Fatalf("screen %d section %d asks for a change", g, sec)
			}
			id, ok := ids[s.key()]
			if !ok && limit < demoLimit {
				continue
			}
			if !ok {
				t.Fatalf("screen %d section %d is past the demo's limit of %d screens", g+1, sec, limit)
			}
			f.Anchors[fmt.Sprintf("%d.%d", g+1, sec)] = id
		}
	}
	if s, ok := d.session([]string{"2", "Enter"}); ok {
		if id, ok := ids[s.key()]; ok {
			f.Anchors["details"] = id
		}
	}
	for _, step := range demoTour {
		f.Tour = append(f.Tour, [2]any{step.key, step.wait})
	}
	return f
}

func demoJSON(f *demoFrames) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(f); err != nil {
		panic(err)
	}
	return b.Bytes()
}

func TestDemoFrames(t *testing.T) {
	if raceDetector {
		makeDemo(t, 40) // the walk, briefly, for the race detector
		return
	}
	f := makeDemo(t, demoLimit)
	got := demoJSON(f)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(demoFile, got, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("%d frames, %d lines, %d bytes", len(f.Frames), len(f.Lines), len(got))
		return
	}
	want, err := os.ReadFile(demoFile)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("the website's dashboard demo is out of date. Run: go test ./internal/dashboard -update")
	}
}

// TestDemoTour checks that every key of the tour leads somewhere.
func TestDemoTour(t *testing.T) {
	d := newDemoHost(t)
	var path []string
	for _, step := range demoTour {
		path = append(path, step.key)
		if _, ok := d.session(path); !ok {
			t.Fatalf("tour key %s after %v asks for a change", step.key, path[:len(path)-1])
		}
	}
}
