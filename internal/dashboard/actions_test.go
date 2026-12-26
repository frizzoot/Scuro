package dashboard

import (
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/cli"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

// TestFrontEndsSendTheSameRequests checks that the CLI flags and the
// dashboard keys for one action build the same daemon request.
func TestFrontEndsSendTheSameRequests(t *testing.T) {
	v := helperipc.VMInfo{Name: "web-1", Instance: "i-web", State: helperipc.StateRunning}
	key := func(r rune) helperipc.Request {
		a, ok := vmActionFor(r)
		if !ok {
			t.Fatalf("no dashboard key %q", r)
		}
		d, _ := a.build(v, v.Name)
		return d.Req
	}
	cliRequest := func(cmd, usage string, args ...string) helperipc.Request {
		req, ok := cli.StopFlags(cmd, usage, args, io.Discard)
		if !ok {
			t.Fatalf("%s %v: flags refused", cmd, args)
		}
		return req
	}
	for name, pair := range map[string][2]helperipc.Request{
		"stop":       {cliRequest("stop", cli.StopUsage, "web-1"), key('s')},
		"force stop": {cliRequest("stop", cli.StopUsage, "-force", "web-1"), key('S')},
		"restart":    {cliRequest("restart", cli.RestartUsage, "-instance", "i-web", "web-1"), key('r')},
	} {
		if !reflect.DeepEqual(pair[0], pair[1]) {
			t.Errorf("%s: CLI sends %+v, dashboard sends %+v", name, pair[0], pair[1])
		}
	}
	if got := key('d'); !reflect.DeepEqual(got, app.ChangeRemoveVM("web-1").Req) {
		t.Errorf("forget: dashboard sends %+v", got)
	}
}

var runImgs = []helperipc.ImageInfo{
	{Name: "base", Tier: "native", Release: 3},
	{Name: "web", Tier: "native", Release: 1},
	{Name: "old", Error: "image old: release 1 is older than 2 (rollback)"},
}

// loadImages answers the image list New VM asked for when it opened.
func loadImages(t *testing.T, m *dashModel, a *app.DashAction) {
	t.Helper()
	if a == nil || a.Req.Op != opStorage || !a.Local {
		t.Fatalf("New VM did not read the images: %+v (%s)", a, m.status)
	}
	m.result(dashResult{act: *a, resp: &helperipc.Response{}, stor: &app.StorageData{Images: runImgs}})
}

// r on a policy opens New VM with the policy as its template, the image
// named like it and a label made from the image.
func TestNewVMFromPolicy(t *testing.T) {
	m := polModel(t, polBase, "", false)
	loadImages(t, m, press(m, "r"))
	if m.mode != modeLaunch || m.runBack != modePolicies || m.nv.sel != nvActions {
		t.Fatalf("form: mode %v back %v row %d", m.mode, m.runBack, m.nv.sel)
	}
	if m.nv.tmpl == nil || m.nv.tmpl.Pol.Name != "web" || m.nv.image != "web" || m.nv.label != "Web 2" || m.nvHost() != "web-2" {
		t.Fatalf("not filled in: template %+v image %q label %q", m.nv.tmpl, m.nv.image, m.nv.label)
	}
	setLabel(t, m, "Web One")
	if m.nvHost() != "web-one" {
		t.Fatalf("label: host %q", m.nvHost())
	}
	a := press(m, "y")
	if a == nil || a.Req.Op != opNewVMStart || a.Req.Image != "web" || a.Req.Label != "Web One" || a.Req.Forget || a.Req.ReuseVault {
		t.Fatalf("save and start: %+v (%s)", a, m.status)
	}
	sent, err := policy.Parse([]byte(a.Req.Policy))
	if err != nil || sent.Name != "web-one" || !strings.Contains(a.Req.Policy, "api.example.com") {
		t.Fatalf("policy sent: %v\n%s", err, a.Req.Policy)
	}
	// Esc on the form goes back to where r was pressed.
	m = polModel(t, polBase, "", false)
	press(m, "r")
	if press(m, "\x1b"); m.mode != modePolicies {
		t.Fatalf("Esc: %v", m.mode)
	}
	m = polModel(t, polBase, "", false)
	press(m, "\r")
	press(m, "r")
	if press(m, "\x1b"); m.mode != modePolicy {
		t.Fatalf("from the policy page: %v", m.mode)
	}
	// An invalid file and read-only mode open nothing.
	m = polModel(t, `{"version":1}`, "", false)
	if a := press(m, "r"); a != nil || m.mode != modePolicies || !m.statusE {
		t.Fatalf("invalid file: %+v", a)
	}
	m = polModel(t, polBase, "", false)
	m.readOnly = true
	if a := press(m, "r"); a != nil || m.mode != modePolicies || !strings.Contains(m.status, "Read-only") {
		t.Fatalf("read-only: %+v %q", a, m.status)
	}
}

// A policy whose name a saved VM has as its hostname gives the new VM the
// next free hostname: New VM never replaces a saved VM.
func TestNewVMNeverReplacesASavedVM(t *testing.T) {
	m := polModel(t, polBase, polBase, false)
	loadImages(t, m, press(m, "r"))
	if m.nv.label != "Web 2" || m.nvHost() != "web-2" {
		t.Fatalf("suggested %q (%s), want Web 2 (web-2)", m.nv.label, m.nvHost())
	}
	setLabel(t, m, "Web")
	if host := m.nvHost(); host != "web-2" {
		t.Fatalf("hostname %q, want web-2", host)
	}
	a := press(m, "s")
	if a == nil || a.Req.Op != opNewVM || a.Req.Label != "Web" || !strings.Contains(a.Req.Policy, `"web-2"`) {
		t.Fatalf("save: %+v (%s)", a, m.status)
	}
	// A hostname typed in that a saved VM has is refused, the text kept.
	m = polModel(t, polBase, polBase, false)
	loadImages(t, m, press(m, "r"))
	nvRow(m, nvHostname)
	if typeText(m, "\x7f\x7f\x7f\x7f\x7fweb"); m.mode != modeText || !m.statusE || string(m.text.buf) != "web" {
		t.Fatalf("taken hostname: mode %v %q buf %q", m.mode, m.status, string(m.text.buf))
	}
}

func TestGPUTakeAndGive(t *testing.T) {
	gpus := func() *dashModel {
		m := storageModel()
		m.stSec = stGPUs
		return m
	}
	// Take acts on the selected card: the one the host uses, asked in red.
	m := gpus()
	m.stSel[stGPUs] = 1
	press(m, "t")
	if m.mode != modeConfirm || !m.promptDanger || !strings.Contains(m.prompt, "stops the desktop") || !strings.Contains(m.prompt, "0000:02:00.0") {
		t.Fatalf("take prompt %q", m.prompt)
	}
	a := press(m, "y")
	if a == nil || a.Req.Op != opGPUHandoff || !a.Local || len(a.Argv) != 2 || a.Argv[0] != "start" || a.Argv[1] != "0000:02:00.0" {
		t.Fatalf("take action %+v", a)
	}
	m.busy = ""
	if next := m.result(dashResult{act: *a, resp: &helperipc.Response{}}); next == nil || next.Req.Op != opStorage {
		t.Fatalf("after take: %+v", next)
	}
	// VMs cannot use this card, so there is nothing to take or give back.
	for _, key := range []string{"t", "g"} {
		m = gpus()
		m.stSel[stGPUs] = 1
		m.stor.Cards[1].State = helperipc.CardUnsupported
		if a := press(m, key); a != nil || m.mode == modeConfirm || !m.statusE || !strings.Contains(m.status, "NVIDIA") {
			t.Fatalf("%s on an unsupported card: %+v %q", key, a, m.status)
		}
	}
	// Take on a card the host does not use says why, for that card.
	for _, sel := range []int{0, 2, 3} {
		m = gpus()
		m.stSel[stGPUs] = sel
		if a := press(m, "t"); a != nil || m.mode == modeConfirm || !m.statusE || !strings.Contains(m.status, m.stor.Cards[sel].Addr) {
			t.Fatalf("take on card %d: %+v %q", sel, a, m.status)
		}
	}
	// Give acts on the selected card too: refused while a VM holds it, refused
	// for a card the host has, asked for a card handed to VMs.
	m = gpus()
	if a := press(m, "g"); a != nil || m.mode == modeConfirm || !m.statusE || !strings.Contains(m.status, "in use by web") {
		t.Fatalf("held: %+v %q", a, m.status)
	}
	m = gpus()
	m.stSel[stGPUs] = 1
	if a := press(m, "g"); a != nil || m.mode == modeConfirm || !m.statusE || !strings.Contains(m.status, "0000:02:00.0") {
		t.Fatalf("host card: %+v %q", a, m.status)
	}
	m = gpus()
	m.stSel[stGPUs] = 2
	press(m, "g")
	if m.mode != modeConfirm || m.promptDanger || !strings.Contains(m.prompt, "0000:03:00.0") {
		t.Fatalf("give prompt %q", m.prompt)
	}
	if a := press(m, "y"); a == nil || len(a.Argv) != 2 || a.Argv[0] != "stop" || a.Argv[1] != "0000:03:00.0" {
		t.Fatalf("give action %+v", a)
	}
	// Only on the GPUs section, and never read-only.
	m = storageModel()
	if a := press(m, "t"); a != nil || m.mode == modeConfirm {
		t.Fatal("t outside the GPUs section")
	}
	m.stSec, m.readOnly = stGPUs, true
	if a := press(m, "t"); a != nil || m.mode == modeConfirm {
		t.Fatal("read-only take")
	}
	if err := runGPUHandoff([]string{"explode"}); err == nil {
		t.Error("an unknown verb was accepted")
	}
	if err := runGPUHandoff([]string{"stop"}); err == nil {
		t.Error("a give without a card was accepted")
	}
}

func TestOpenForward(t *testing.T) {
	m := netModel()
	m.netSec = secForwards
	press(m, "n")
	if m.mode != modeFwdPick || len(m.fwdCands) != 1 || m.fwdCands[0] != (fwdCand{"api", 8000}) {
		t.Fatalf("candidates %+v mode %v", m.fwdCands, m.mode)
	}
	if out := plainRender(m); !strings.Contains(out, "api") || !strings.Contains(out, "8000") {
		t.Errorf("picker lacks the port:\n%s", out)
	}
	probe := press(m, "c")
	if probe == nil || probe.Req.Op != helperipc.OpForwardCheck || probe.Req.Name != "api" || probe.Req.Port != 8000 || probe.Local {
		t.Fatalf("bad service probe %+v", probe)
	}
	m.result(dashResult{act: *probe, resp: &helperipc.Response{ForwardCode: "service_unavailable", Error: "failed"}})
	if m.mode != modeFwdPick || !strings.Contains(plainRender(m), "guest loopback") {
		t.Fatalf("missed probe result %s", plainRender(m))
	}
	press(m, "\r")
	if m.mode != modeConfirm || !strings.Contains(m.prompt, "forward to api port 8000") {
		t.Fatalf("prompt %q", m.prompt)
	}
	a := press(m, "y")
	if a == nil || a.Req.Op != opForwardOpen || !a.Local || a.Argv[0] != "api" || a.Argv[1] != "8000" {
		t.Fatalf("bad action %+v", a)
	}
	m.busy = ""
	if next := m.result(dashResult{act: *a, resp: &helperipc.Response{}}); next == nil || next.Req.Op != opForwards {
		t.Fatalf("after open: %+v", next)
	}
	// A port that already has a forward is not offered again.
	m = netModel()
	m.fwds = []app.ForwardRow{{Name: "api", Port: "8000"}}
	if c := forwardCandidates(m.net, m.fwds); len(c) != 0 {
		t.Errorf("already forwarded: %+v", c)
	}
	// Esc leaves the picker; read-only never opens it; other sections ignore n.
	m = netModel()
	m.netSec = secForwards
	press(m, "n")
	press(m, "\x1b")
	if m.mode != modeNet {
		t.Fatalf("Esc: %v", m.mode)
	}
	m.readOnly = true
	if press(m, "n"); m.mode != modeNet {
		t.Fatal("read-only picker")
	}
	// On Routes, n is Connect; on Host Access it does nothing.
	m = netModel()
	if press(m, "n"); m.mode != modeMenu || !strings.HasPrefix(m.menu.title, "Connect") {
		t.Fatalf("n on Routes: mode %v %q", m.mode, m.menu.title)
	}
	m = netModel()
	m.netSec = secHost
	if press(m, "n"); m.mode != modeNet {
		t.Fatal("n on Host Access")
	}
	if err := runForwardOpen([]string{"web"}); err == nil {
		t.Error("a short argument list was accepted")
	}
}

func TestLogOfAStoppedVMAndScrollBack(t *testing.T) {
	m := testModel()
	m.sel = 2 // old, stopped
	a := press(m, "l")
	if m.mode != modeLogs || a == nil || a.Req.Op != helperipc.OpLogs || a.Req.Name != "old" {
		t.Fatalf("stopped VM log: mode %v act %+v", m.mode, a)
	}
	base := a.Req.Lines
	var lines []string
	for i := 0; i < 100; i++ {
		lines = append(lines, "line "+strings.Repeat("x", i%3))
	}
	lines[0], lines[99] = "FIRST", "LAST"
	m.logs = strings.Join(lines, "\n")
	if out := plainRender(m); !strings.Contains(out, "LAST") || strings.Contains(out, "FIRST") {
		t.Fatalf("latest lines expected:\n%s", out)
	}
	press(m, "\x1b[5~") // PgUp
	if m.logOff == 0 || m.logLines() <= base {
		t.Fatalf("scroll back did not ask for more lines: off %d lines %d base %d", m.logOff, m.logLines(), base)
	}
	if out := plainRender(m); strings.Contains(out, "LAST") {
		t.Errorf("scrolled view still ends at the last line:\n%s", out)
	}
	press(m, "\x1b[F") // End
	if m.logOff != 0 {
		t.Errorf("End did not return to the latest: %d", m.logOff)
	}
	press(m, "\x1b")
	if m.mode != modeList {
		t.Errorf("Esc: %v", m.mode)
	}
}

func TestStartedVMOpensItsLog(t *testing.T) {
	newStart := func() (*dashModel, *app.DashAction) {
		m := polModel(t, polBase, "", false)
		loadImages(t, m, press(m, "r"))
		setLabel(t, m, "web")
		a := press(m, "y")
		if a == nil {
			t.Fatalf("no start: %s", m.status)
		}
		m.busy = ""
		return m, a
	}
	m, a := newStart()
	d := &newVMDaemon{t: t}
	next := m.result(runNewVM(d.be, *a))
	if m.mode != modeLogs || m.logsVM != "web-2" || m.listSec != listAll || next == nil || next.Req.Op != helperipc.OpLogs || next.Req.Name != "web-2" {
		t.Fatalf("mode %v vm %q all %v next %+v", m.mode, m.logsVM, m.listSec, next)
	}
	// A refused start stays where it was and shows the reason.
	m, a = newStart()
	d = &newVMDaemon{t: t, bootFail: "image web is not installed"}
	m.result(runNewVM(d.be, *a))
	if m.mode == modeLogs || !m.statusE || !strings.Contains(m.status, "not installed") {
		t.Fatalf("refused start: mode %v status %q", m.mode, m.status)
	}
}

func TestStatusMessagesFade(t *testing.T) {
	m := testModel()
	m.say("Something failed", true)
	if !strings.Contains(plainRender(m), "Something failed") {
		t.Fatal("a fresh message must show")
	}
	m.statusAt = time.Now().Add(-2*defaultMessageSeconds*time.Second - time.Second)
	if out := plainRender(m); strings.Contains(out, "Something failed") || m.status != "" {
		t.Fatalf("an old error should be gone:\n%s", out)
	}
	m.say("Done", false)
	m.statusAt = time.Now().Add(-defaultMessageSeconds*time.Second - time.Second)
	plainRender(m)
	if m.status != "" {
		t.Error("an old result should be gone")
	}
	// Changing screen drops the message too.
	m.say("Stale", true)
	m.gotoScreen(screenNetwork)
	if m.status != "" {
		t.Error("message survived a screen change")
	}
}

// r on an image opens New VM with that image and the policy named like it.
func TestNewVMFromAnImage(t *testing.T) {
	images := func(sel int) *dashModel {
		m := polModel(t, polBase, "", false)
		m.stor, m.stLoaded, m.mode, m.stSec = &app.StorageData{Images: runImgs}, true, modeStorage, stImages
		m.stSel[stImages] = sel
		return m
	}
	m := images(1) // web
	a := press(m, "r")
	if a == nil || a.Req.Op != opStorage || m.mode != modeLaunch || m.runBack != modeStorage {
		t.Fatalf("New VM: %+v mode %v back %v", a, m.mode, m.runBack)
	}
	if m.nv.image != "web" || m.nv.tmpl == nil || !m.nv.autoPolicy {
		t.Fatalf("not filled in: image %q template %+v", m.nv.image, m.nv.tmpl)
	}
	setLabel(t, m, "Front")
	if a := press(m, "y"); a == nil || a.Req.Op != opNewVMStart || a.Req.Image != "web" || a.Req.Label != "Front" {
		t.Fatalf("start %+v (%s)", a, m.status)
	}
	// Esc returns to the images.
	m = images(1)
	press(m, "r")
	if press(m, "\x1b"); m.mode != modeStorage {
		t.Fatalf("Esc: %v", m.mode)
	}
	// An image that cannot start, and read-only mode, open nothing.
	m = images(2)
	if a := press(m, "r"); a != nil || m.mode != modeStorage || !m.statusE {
		t.Fatalf("bad image: %+v %v", a, m.mode)
	}
	m = images(1)
	m.readOnly = true
	if a := press(m, "r"); a != nil || m.mode != modeStorage {
		t.Fatal("read-only")
	}
}
