package dashboard

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"scuro/internal/app"
	"scuro/internal/firewall"
	"scuro/internal/helperipc"
	"scuro/internal/peer"
)

func netVMs() []helperipc.VMNet {
	return []helperipc.VMNet{
		{Name: "web", Running: true, E2E: true,
			Routes:    []helperipc.NetRoute{{To: "api", Port: 8000}, {To: "db", Port: 5432}, {To: "ghost", Port: 1}, {To: "cache", Port: 6379}, {To: "old", Port: 9}},
			HostPorts: []int{8080, 5432}, Internal: []string{"10.1.2.0/24"}},
		{Name: "api", Running: true, E2E: true,
			Listen: []helperipc.NetListen{{Port: 8000, From: []string{"web", "host"}}, {Port: 9000, From: []string{"batch"}}}},
		{Name: "db", Running: true, E2E: true, Listen: []helperipc.NetListen{{Port: 5432, From: []string{"api"}}}},
		{Name: "cache", Running: true, E2E: false, Listen: []helperipc.NetListen{{Port: 6379, From: []string{"web"}}}},
		{Name: "old", Running: false, E2E: true, Listen: []helperipc.NetListen{{Port: 9, From: []string{"web"}}}},
		{Name: "batch", Running: true, E2E: true},
	}
}

func findRoute(rows []app.RouteRow, from, to string, port int) (app.RouteRow, bool) {
	for _, r := range rows {
		if r.From == from && r.To == to && r.Port == port {
			return r, true
		}
	}
	return app.RouteRow{}, false
}

func TestRoutesAreJoinedFromBothSides(t *testing.T) {
	rows := app.BuildRoutes(netVMs())
	cases := []struct {
		from, to string
		port     int
		status   string
		note     string
	}{
		{"web", "api", 8000, app.StatusOpen, ""},
		{"web", "db", 5432, app.StatusBlocked, "does not allow web"},
		{"web", "ghost", 1, app.StatusUnavailable, app.NoteToUnavailable},
		{"web", "cache", 6379, app.StatusBlocked, "End-to-end"},
		{"web", "old", 9, app.StatusAgreed, "old is not running"},
		{"host", "api", 8000, app.StatusOpen, ""},
		{"batch", "api", 9000, app.StatusBlocked, "has no route"},
	}
	for _, c := range cases {
		r, ok := findRoute(rows, c.from, c.to, c.port)
		if !ok || r.Status != c.status || !strings.Contains(r.Note, c.note) {
			t.Errorf("%s -> %s:%d: got %+v ok=%v", c.from, c.to, c.port, r, ok)
		}
	}
	// A listen rule naming a VM nobody shows is the literal rule of the
	// listener, and nothing about the caller.
	vms := netVMs()
	vms[1].Listen = append(vms[1].Listen, helperipc.NetListen{Port: 7, From: []string{"someone-elses"}})
	r, ok := findRoute(app.BuildRoutes(vms), "someone-elses", "api", 7)
	if !ok || r.Status != app.StatusUnavailable || r.Note != app.NoteFromUnavailable || r.Unavailable != "from" || r.Fix != "" || r.FixVM != "" {
		t.Errorf("a caller that is not shown: %+v ok=%v", r, ok)
	}
	// A callee that serves nothing on the port.
	vms = netVMs()
	vms[2].Listen = nil
	if r, _ := findRoute(app.BuildRoutes(vms), "web", "db", 5432); !strings.Contains(r.Note, "does not serve") {
		t.Errorf("no listener: %+v", r)
	}
}

func TestHostRowsCompareWithTheFirewall(t *testing.T) {
	fw := &firewall.Settings{HostPorts: []int{8080, 9999}, Internal: []string{"10.1.0.0/16"}}
	rows := app.BuildHostRows(netVMs(), fw)
	get := func(kind, target string) app.HostRow {
		for _, r := range rows {
			if r.Kind == kind && r.Target == target {
				return r
			}
		}
		t.Fatalf("no row %s %s in %+v", kind, target, rows)
		return app.HostRow{}
	}
	if r := get("Host port", "8080"); !r.Open || r.VM != "web" {
		t.Errorf("8080: %+v", r)
	}
	if r := get("Host port", "5432"); r.Open {
		t.Errorf("5432 must be closed: %+v", r)
	}
	if r := get("Host port", "9999"); !r.Open || r.VM != "-" {
		t.Errorf("an open port nobody asks for must be listed: %+v", r)
	}
	if r := get("Private range", "10.1.2.0/24"); !r.Open {
		t.Errorf("a range inside an open range is open: %+v", r)
	}
	// No firewall: everything asked for is closed.
	for _, r := range app.BuildHostRows(netVMs(), nil) {
		if r.Open {
			t.Errorf("open without a firewall: %+v", r)
		}
	}
}

func netModel() *dashModel {
	m := testModel()
	m.color = true
	m.net, m.netLoaded = netVMs(), true
	m.fw = &firewall.Settings{HostPorts: []int{8080}}
	m.mode = modeNet
	return m
}

func TestScreensCycle(t *testing.T) {
	m := testModel()
	want := []dashMode{modeNet, modeStorage, modeView, modeHost, modeSettings, modeInventory, modeList}
	for i, w := range want {
		press(m, "\t")
		if m.mode != w {
			t.Fatalf("Tab %d: mode %v want %v", i, m.mode, w)
		}
	}
	press(m, "\x1b[Z")
	if m.mode != modeInventory {
		t.Fatalf("Shift-Tab from Machines: %v", m.mode)
	}
	if a := press(m, "3"); m.mode != modeNet || a == nil || a.Req.Op != helperipc.OpNetwork {
		t.Fatalf("3: mode %v act %+v", m.mode, a)
	}
	if a := press(m, "\t"); m.mode != modeStorage || a == nil || !a.Local || a.Req.Op != opStorage {
		t.Fatalf("Tab from Network: %v %+v", m.mode, a)
	}
	if a := press(m, "\t"); m.mode != modeView || m.viewSec != viewVMRules || a == nil || !a.Local || a.Req.Op != opPolicyScan {
		t.Fatalf("Tab from Storage: %v %+v", m.mode, a)
	}
	press(m, "2")
	if a := press(m, "6"); m.mode != modeHost || a == nil || a.Req.Op != opHost {
		t.Fatalf("6: mode %v act %+v", m.mode, a)
	}
	if press(m, "7"); m.mode != modeSettings || m.setSec != 0 {
		t.Fatalf("7: mode %v", m.mode)
	}
}

func TestNetworkSectionsAndHostChange(t *testing.T) {
	m := netModel()
	press(m, "\x1b[C") // Right: Host Access
	if m.netSec != secHost {
		t.Fatalf("section %d", m.netSec)
	}
	// Rows are sorted: Host port 5432 (closed) first.
	if a := press(m, "d"); a != nil || m.mode != modeNet || !strings.Contains(m.status, "does not allow port 5432") {
		t.Fatalf("deny of a closed port: act %+v status %q", a, m.status)
	}
	press(m, "a")
	if m.mode != modeMenu || m.menu.title != "Allow port 5432 in the firewall?" || m.menu.items[0].label != "Back" || m.menu.items[1].danger {
		t.Fatalf("allow review: mode %v %+v", m.mode, m.menu)
	}
	if info := strings.Join(m.menu.info, " "); !strings.Contains(info, "Asked for by: web (5432)") || !strings.Contains(info, "password") {
		t.Fatalf("allow review: %q", info)
	}
	plainRender(m)
	a := press(m, "\x1b[B\r")
	if a == nil || a.Req.Op != opFirewallEdit || !a.Local || strings.Join(a.Argv, " ") != "allow-host-port 5432" || m.busy == "" {
		t.Fatalf("bad action %+v", a)
	}
	if m.mode != modeNet {
		t.Fatalf("should stay on the Network screen: %v", m.mode)
	}
	// Back and Esc cancel, and nothing runs.
	m.busy = ""
	press(m, "a")
	if a := press(m, "\r"); a != nil {
		t.Fatalf("Back sent %+v", a)
	}
	press(m, "a")
	if a := press(m, "\x1b"); a != nil {
		t.Fatalf("Esc sent %+v", a)
	}
	// A firewall changed while the review was open is not changed blindly.
	press(m, "a")
	plainRender(m)
	m.fw = &firewall.Settings{HostPorts: []int{8080, 5432}}
	if a := press(m, "\x1b[B\r"); a != nil || !m.statusE {
		t.Fatalf("a stale review ran: %+v %q", a, m.status)
	}
	// Without a firewall, or after a failed read, there is nothing to change.
	m.fw = nil
	if a := press(m, "a"); a != nil || m.mode != modeNet {
		t.Fatal("no firewall: must refuse")
	}
	m.fw, m.netErr = &firewall.Settings{HostPorts: []int{8080}}, "the daemon did not answer"
	if a := press(m, "a"); a != nil || m.mode != modeNet || !strings.Contains(m.status, "Nothing was changed") {
		t.Fatalf("stale rows: %q", m.status)
	}
	m.netErr = ""
	// A finished change reloads the settings; a refused sudo is shown as is.
	m.busy = ""
	next := m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: opFirewallEdit}, Local: true}, resp: &helperipc.Response{}})
	if next == nil || next.Req.Op != opFirewallState {
		t.Fatalf("after a change: %+v", next)
	}
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: opFirewallEdit}, Local: true}, resp: &helperipc.Response{}, err: errors.New("The firewall was not changed")})
	if !m.statusE || !strings.Contains(m.status, "not changed") || strings.Contains(m.status, "daemon") {
		t.Fatalf("status %q", m.status)
	}
}

func TestCloseForward(t *testing.T) {
	m := netModel()
	m.fwds = []app.ForwardRow{{Unit: "scuro-forward-web-8080.service", Name: "web", Port: "8080", State: "active/running", Listen: "127.0.0.1:8080"}}
	m.netSec = secForwards
	press(m, "d")
	if m.mode != modeConfirm || !strings.Contains(m.prompt, "Close the forward to web port 8080") {
		t.Fatalf("prompt %q", m.prompt)
	}
	a := press(m, "y")
	if a == nil || a.Req.Op != opForwardStop || a.Argv[0] != "scuro-forward-web-8080.service" {
		t.Fatalf("bad action %+v", a)
	}
	if err := runForwardStop("../../bin/sh"); err == nil {
		t.Error("a unit name that is not a forward was accepted")
	}
}

func TestForwardDetailSaysWhoCanUseIt(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		needs *bool
		want  string
	}{{&yes, "Only programs of this account"}, {&no, "Every program on this host"}, {nil, "cannot tell"}} {
		m := netModel()
		m.fwds = []app.ForwardRow{{Unit: "u", Name: "web", Port: "8080", State: "active/running", Listen: "127.0.0.1:8080", NeedsKey: c.needs}}
		m.netSec = secForwards
		m.forwardDetail()
		if out := m.render(); !strings.Contains(out, c.want) {
			t.Errorf("no %q in:\n%s", c.want, out)
		}
	}
}

func TestNetworkReadOnly(t *testing.T) {
	m := netModel()
	m.readOnly = true
	press(m, "\x1b[C")
	for _, k := range []string{"a", "d", "y"} {
		if a := press(m, k); a != nil || m.mode == modeConfirm {
			t.Fatalf("read-only %q: %+v", k, a)
		}
	}
	press(m, "\x1b[C")
	for _, k := range []string{"d", "y"} {
		if a := press(m, k); a != nil || m.mode == modeConfirm {
			t.Fatalf("read-only forwards %q: %+v", k, a)
		}
	}
	for _, op := range []string{opFirewallEdit, opForwardStop} {
		if readOnlyOps[op] {
			t.Errorf("%s must not be allowed in read-only mode", op)
		}
	}
	m.w, m.h = 140, 20
	if strings.Contains(m.keyHint(140), "Close") || strings.Contains(m.keyHint(140), "Allow") {
		t.Errorf("read-only key line offers changes: %q", m.keyHint(140))
	}
}

func TestNetworkRenders(t *testing.T) {
	sgr := regexp.MustCompile("\x1b\\[[0-9;]*m")
	m := netModel()
	m.net = append(m.net, helperipc.VMNet{Name: "ev\x1b[2Jil", Running: true, E2E: true, HostPorts: []int{1}})
	m.fwds = []app.ForwardRow{{Unit: "u", Name: "web", Port: "8080", State: "active/running", Listen: "127.0.0.1:8080"}}
	for sec := 0; sec < numNetSections; sec++ {
		m.netSec = sec
		for _, size := range [][2]int{{140, 24}, {80, 14}, {40, 8}, {10, 3}} {
			m.w, m.h = size[0], size[1]
			out := sgr.ReplaceAllString(m.render(), "")
			if strings.Count(out, "\n")+1 != max(m.h, 6) {
				t.Errorf("section %d size %v: %d lines", sec, size, strings.Count(out, "\n")+1)
			}
			if strings.ContainsAny(strings.ReplaceAll(out, "\n", ""), "\x07\x1b") {
				t.Errorf("control character on screen: %q", out)
			}
			for _, l := range strings.Split(out, "\n") {
				if utf8.RuneCountInString(l) > max(m.w, 20) {
					t.Errorf("line too wide: %q", l)
				}
			}
		}
	}
	m.w, m.h = 120, 24
	want := map[int][]string{
		secRoutes:   {"Routes", "Host Access", "Forwards", "FROM", "STATUS", "Allowed", "Blocked", "Waiting", "does not allow web", "Network"},
		secHost:     {"Host port 8080", "Open", "Closed", "Private range 10.1.2.0/24", "FIREWALL"},
		secForwards: {"VM", "127.0.0.1:8080"},
	}
	for sec, words := range want {
		m.netSec = sec
		out := sgr.ReplaceAllString(m.render(), "")
		for _, w := range words {
			if !strings.Contains(out, w) {
				t.Errorf("section %d lacks %q:\n%s", sec, w, out)
			}
		}
	}
	m.netSec, m.fw, m.fwErr = secHost, nil, errors.New("x")
	if out := sgr.ReplaceAllString(m.render(), ""); !strings.Contains(out, "Unavailable") {
		t.Errorf("unreadable firewall:\n%s", out)
	}
}

// A long review in a short window keeps its choices and keys: the text
// scrolls above them.
func TestLongQuestionKeepsItsAnswerKeys(t *testing.T) {
	m := netModel()
	m.netSec = secHost
	press(m, "a")
	m.w, m.h = 60, 12
	out := plainRender(m)
	for _, want := range []string{"Back", "Allow in Firewall", "PgDn", "Enter"} {
		if !strings.Contains(out, want) {
			t.Fatalf("%q was cut off:\n%s", want, out)
		}
	}
}

func TestHeaderLayout(t *testing.T) {
	sgr := regexp.MustCompile("\x1b\\[[0-9;]*m")
	m := netModel()
	m.set.Theme = themeTerminal
	m.w, m.h = 100, 14
	lines := strings.Split(sgr.ReplaceAllString(m.render(), ""), "\n")
	// The title on the left, when the list was read against the right edge.
	if !strings.HasPrefix(lines[0], " Scuro Dashboard ") || !regexp.MustCompile(`Refreshed \d\d:\d\d:\d\d$`).MatchString(strings.TrimRight(lines[0], " ")) {
		t.Errorf("first line: %q", lines[0])
	}
	// The current screen and section are marked with brackets, so that they
	// show without colour.
	if got := strings.Join(strings.Fields(lines[1]), " "); got != "1 Home 2 Machines [3 Network] 4 Assets 5 Access 6 Host 7 Settings" {
		t.Errorf("second line: %q", lines[1])
	}
	if got := strings.Join(strings.Fields(lines[2]), " "); !strings.HasPrefix(got, "[Routes] Host Access Forwards") || !strings.HasSuffix(got, "8 routes · 5 need review") {
		t.Errorf("third line (Network sections): %q", lines[2])
	}
	// The sections sit at the left edge on every screen, so the row does not
	// move sideways when the screen changes.
	if at := strings.Index(lines[2], "[Routes]"); at != 1 {
		t.Errorf("sections start at column %d, want 1", at)
	}
	m.mode = modeList
	lines = strings.Split(sgr.ReplaceAllString(m.render(), ""), "\n")
	if strings.Contains(lines[2], "Routes") {
		t.Errorf("sections only belong to the Network screen: %q", lines[2])
	}
}

func TestReadOnlyStillLoadsEveryScreen(t *testing.T) {
	// Every request a screen makes just to look must pass the read-only gate.
	for _, op := range []string{helperipc.OpList, helperipc.OpInfo, helperipc.OpLogs, helperipc.OpSecretListTyped,
		helperipc.OpNetwork, opForwards, opFirewallState, opPolicyScan, helperipc.OpPolicies} {
		if !readOnlyOps[op] {
			t.Errorf("%s is blocked in read-only mode, so its screen would not load", op)
		}
	}
	m := testModel()
	m.readOnly = true
	for g, secs := range screenSections {
		for i := range secs {
			if a := m.gotoSection(g, i); a != nil && !readOnlyOps[a.Req.Op] {
				t.Errorf("%s, %s asks for %+v, which read-only mode would refuse", screenNames[g], secs[i].name, a)
			}
		}
	}
}

func TestTabHintNamesTheNextScreen(t *testing.T) {
	m := testModel()
	m.w = 200
	want := []struct {
		mode dashMode
		next string
	}{{modeInventory, "Tab Machines"}, {modeList, "Tab Network"}, {modeNet, "Tab Assets"}, {modeStorage, "Tab Access"}, {modePolicies, "Tab Host"}, {modeSecrets, "Tab Host"}, {modeHost, "Tab Settings"}, {modeSettings, "Tab Home"}}
	for _, c := range want {
		m.mode, m.netSec, m.stSec = c.mode, secRoutes, stImages
		if h := m.keyHint(200); !strings.Contains(h, c.next) {
			t.Errorf("mode %v: key line %q lacks %q", c.mode, h, c.next)
		}
	}
}

func TestPeersSection(t *testing.T) {
	m := netModel()
	m.w, m.h = 120, 20
	m.netSec = secPeers
	if out := plainScreen(m); !strings.Contains(out, "Loading") && !strings.Contains(out, "loading") {
		t.Errorf("before the list is read:\n%s", out)
	}
	m.peersLoaded = true
	if out := plainScreen(m); !strings.Contains(out, "No paired hosts") {
		t.Errorf("empty list:\n%s", out)
	}
	m.peers = []peer.Peer{
		{Name: "workstation", Address: "ssh://admin@10.0.0.21", Fingerprint: strings.Repeat("ab", 32), PairedAt: time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)},
		{Name: "lab", Address: "ssh://scuro@10.0.0.30:2222", Fingerprint: strings.Repeat("cd", 32)},
		{Name: "new", Fingerprint: strings.Repeat("ef", 32)},
	}
	out := plainScreen(m)
	for _, want := range []string{"3 peers", "NAME", "workstation", "SSH", "admin@10.0.0.21", "lab", "scuro@10.0.0.30:2222", "new", "Not set"} {
		if !strings.Contains(out, want) {
			t.Errorf("Peers lacks %q:\n%s", want, out)
		}
	}
	// The list is read without a daemon, and also in read-only mode.
	a := m.gotoSection(screenNetwork, 3)
	if a == nil || a.Req.Op != opPeerList || !a.Local || !readOnlyOps[opPeerList] {
		t.Fatalf("section action %+v", a)
	}
	// No keys change anything on this section.
	for _, k := range []string{"n", "a", "d", "\r"} {
		if act := press(m, k); act != nil {
			t.Errorf("key %q on Peers did %+v", k, act)
		}
	}
}

func TestNetworkReviewUnavailableTarget(t *testing.T) {
	m := netModel()
	m.net = []helperipc.VMNet{{Name: "web", Routes: []helperipc.NetRoute{{To: "gone", Port: 5432}}}}
	press(m, "\r")
	if m.mode == modeNet {
		t.Errorf("Enter left the route list with only %q", m.status)
	}
}

func TestNetworkReviewPreserveRoute(t *testing.T) {
	m := netModel()
	m.net = []helperipc.VMNet{{Name: "web", Routes: []helperipc.NetRoute{{To: "db", Port: 5432}}}}
	fresh := []helperipc.VMNet{{Name: "web", Routes: []helperipc.NetRoute{{To: "api", Port: 8443}, {To: "db", Port: 5432}}}}
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: helperipc.OpNetwork}}, resp: &helperipc.Response{Net: fresh}})
	if v := m.routeRows()[m.netSel[secRoutes]]; v.To != "db" {
		t.Errorf("selected db changed to %s after refresh", v.To)
	}
}

func TestNetworkReviewHiddenHostRows(t *testing.T) {
	m := netModel()
	m.netSec = secHost
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: helperipc.OpNetwork}}, err: errors.New("network unavailable")})
	t.Log(plainScreen(m))
	press(m, "a")
	if m.mode == modeConfirm {
		t.Errorf("opened a firewall action on a hidden row: %s", m.prompt)
	}
}

func TestNetworkReviewCoveredRange(t *testing.T) {
	m := netModel()
	m.netSec = secHost
	m.net = []helperipc.VMNet{{Name: "web", Internal: []string{"10.1.2.0/24"}}}
	m.fw.HostPorts = nil
	m.fw.Internal = []string{"10.0.0.0/8"}
	for i, r := range m.hostRows() {
		if r.VM == "web" {
			m.netSel[secHost] = i
		}
	}
	press(m, "d")
	if m.mode == modeConfirm && strings.Contains(m.prompt, "Close the range 10.1.2.0/24") {
		t.Errorf("offered ineffective action: %s", m.prompt)
	}
}

func TestNetworkReviewNewDefinitionDuringPickerLoad(t *testing.T) {
	m, _ := workerModel(t, polBase)
	m.mode = modeList
	for i, v := range m.vms {
		if v.Name == "worker" {
			m.sel = i
		}
	}
	scan := press(m, "P")
	if scan == nil {
		t.Fatal("scan did not start")
	}
	updated := append([]helperipc.VMInfo(nil), m.allVMs...)
	for i, v := range updated {
		if v.Name == "worker" {
			updated[i].Definition = "another-id"
			updated[i].Label = "Replacement"
		}
	}
	m.setVMs(updated)
	for i, v := range m.polLive {
		if v.Name == "worker" {
			m.polLive[i].Base = "replacement-base"
		}
	}
	m.result(dashResult{act: *scan, resp: &helperipc.Response{}, pol: m.polFiles, live: m.polLive})
	if m.mode == modeMenu && strings.Contains(m.menu.title, "Replacement") {
		t.Errorf("picker followed replacement while loading: %q", m.menu.title)
	}
}

func TestNetworkReviewReadOnlySource(t *testing.T) {
	m, _ := workerModel(t, polBase)
	m.polFiles[0].Writable = false
	press(m, "e")
	if m.mode != modeMenu && !strings.Contains(strings.ToLower(m.status), "copy") {
		t.Errorf("no path forward: %q", m.status)
	}
}

func TestNetworkReviewPendingAfterExternalSave(t *testing.T) {
	m, _ := workerModel(t, polBase)
	m.polPending = map[string]polPending{"web": {def: "web-id", text: []byte(polBase)}}
	pre := press(m, "a\r")
	if pre == nil {
		t.Fatal("no preview")
	}
	previewed(m, pre, helperipc.ApplyResult{Live: true, SavedDiffers: false, Base: "wb"}, "")
	info := strings.Join(m.menu.info, " ")
	if strings.Contains(info, "were not saved") && strings.Contains(info, "they are saved") {
		t.Errorf("contradictory persistence information: %s", info)
	}
}

func TestNetworkReviewProjectOutside(t *testing.T) {
	m := homeModel(t)
	p := m.homeIndex[0]
	p.Members = p.Members[:1]
	// Supply the public wire form to avoid naming internal CLI types.
	if err := json.Unmarshal([]byte(`{"checks":[{"from":"web","to":"gone","port":5432,"found":"Outside","listed":true,"result":"Pass"}]}`), &p); err != nil {
		t.Fatal(err)
	}
	if len(p.Checks) != 1 || !p.Checks[0].Listed || p.Checks[0].From != "web" {
		t.Fatalf("fixture mismatch: %+v", p.Checks)
	}
	m.projectDetail = &p
	if len(m.disconnectCandidates("")) == 0 {
		t.Error("disconnect picker hides a listed route with one remaining VM")
	}
}
