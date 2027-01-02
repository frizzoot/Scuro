package dashboard

import (
	"strings"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
)

func detailModel() *dashModel {
	m := &dashModel{w: 120, h: 40, now: time.Unix(100000, 0), color: false}
	m.hostName, m.userName = "host01", "alice"
	m.setVMs([]helperipc.VMInfo{
		{Name: "web", State: helperipc.StateRunning, Image: "debian-base", Started: 99000, Channel: "secure", Owner: "alice", PID: 4242, CID: 7,
			TPM: "measured", Scratch: "encrypted", EndToEnd: "on", Inspect: "read-only", Health: "ok", HostPorts: []int{22, 8080},
			Stats: &helperipc.VMStats{CPUPercent: 23, MemUsedMiB: 900, MemTotalMiB: 4096, ScratchUsed: 100, ScratchTotal: 10240, NetCheck: "isolated"}},
		{Name: "db", State: helperipc.StateRunning, Image: "debian-base", Started: 99000, Channel: "secure", Owner: "alice"},
		{Name: "old", State: helperipc.StateStopped, Image: "base", Owner: "alice"},
	})
	m.info = &helperipc.VMDetail{Live: true, VCPUs: 4, MemoryMiB: 4096, ScratchMiB: 10240, MaxPIDs: 512, Tier: "native",
		Egress: []string{"api.example.com:443", "pypi.org:80 (read-only)", "host.scuro:1234"}, Routes: []string{"db:5432", "cache:6379"},
		Listen: []string{"8080 <- host,worker"}, Secrets: []string{"host-llm -> host.scuro via Authorization"},
		ConnRate: "20/s burst 40", InspectRPM: 120, Budget: []string{"Upload 12 of 100 MiB", "Download 95 of 100 MiB"}, BudgetState: "near", BudgetResets: "Midnight UTC",
		Denied: []helperipc.DeniedInfo{
			{At: 99990, Dest: "pypi.org:443", Reason: "Not allowed by the policy"},
			{At: 99980, Dest: "pypi.org:443", Reason: "Not allowed by the policy"},
			{At: 99970, Dest: "cache:6379", Reason: "Route not allowed"},
			{At: 99960, Dest: "db:5432", Reason: "Route not allowed"},
			{At: 99950, Dest: "evil.example.net:25", Reason: "Port is always blocked"},
			{At: 99940, Dest: "pypi.org:80", Reason: "A request body is not allowed"},
			{At: 99930, Dest: "other.example.com:443", Reason: "Not allowed by the policy"},
		},
		SecureChannel: "default", EndToEnd: "default", ScratchEnc: "default", VaultSeal: "default", BootTPM: "required", VRAMWipe: "default", Rollback: "default",
		PolicyHash:      "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		SavedPolicyHash: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Volumes:         []string{"models -> /models", "data -> /data"}}
	m.infoVM = "web"
	m.net = []helperipc.VMNet{
		{Name: "web", Running: true, E2E: true, Routes: []helperipc.NetRoute{{To: "db", Port: 5432}, {To: "cache", Port: 6379}}, Listen: []helperipc.NetListen{{Port: 8080, From: []string{"host", "worker"}}}},
		{Name: "db", Running: true, E2E: true, Listen: []helperipc.NetListen{{Port: 5432, From: []string{"api"}}}},
	}
	m.netLoaded = true
	m.fwds = []app.ForwardRow{{Name: "web", Port: "8080", State: "running", Listen: "127.0.0.1:18080"}}
	m.mode = modeInfo
	return m
}

func TestDetailSectionsAndKeys(t *testing.T) {
	m := testModel()
	press(m, "\r") // Enter on web
	if m.mode != modeInfo || m.infoSec != detOverview {
		t.Fatalf("Enter: mode %v section %d", m.mode, m.infoSec)
	}
	if out := plainRender(m); !strings.Contains(out, "[Overview]") || !strings.Contains(out, "Logs") {
		t.Errorf("the header lacks the sections:\n%s", out)
	}
	for i, want := range []int{detLive, detReach, detSecurity, detResources} {
		if a := press(m, "]"); m.infoSec != want || want != detLive && (a == nil || a.Req.Op != helperipc.OpInfo) {
			t.Fatalf("] %d: section %d act %+v", i, m.infoSec, a)
		}
	}
	if a := press(m, "]"); m.mode != modeLogs || a == nil || a.Req.Op != helperipc.OpLogs || a.Req.Name != "web" {
		t.Fatalf("] to Logs: mode %v act %+v", m.mode, a)
	}
	if out := plainRender(m); !strings.Contains(out, "[Logs]") {
		t.Errorf("Logs not marked:\n%s", out)
	}
	// The scrolling keys still scroll the log, and ] wraps to Overview.
	press(m, "\x1b[5~")
	if m.logOff == 0 {
		t.Error("PgUp did not scroll the log")
	}
	if press(m, "]"); m.mode != modeInfo || m.infoSec != detOverview {
		t.Fatalf("] from Logs: mode %v section %d", m.mode, m.infoSec)
	}
	// [ goes the other way, from Overview to Logs and on to Resources.
	press(m, "[")
	if m.mode != modeLogs {
		t.Fatalf("[ from Overview: mode %v", m.mode)
	}
	press(m, "\x1b[D")
	if m.mode != modeInfo || m.infoSec != detResources {
		t.Fatalf("Left from Logs: mode %v section %d", m.mode, m.infoSec)
	}
	// Esc leaves; i opens the Overview again, whatever section was open.
	press(m, "\x1b")
	if m.mode != modeList {
		t.Fatalf("Esc: %v", m.mode)
	}
	press(m, "i")
	if m.mode != modeInfo || m.infoSec != detOverview {
		t.Fatalf("i: mode %v section %d", m.mode, m.infoSec)
	}
}

func TestDetailScrollAndExplicitVMSwitch(t *testing.T) {
	m := testModel() // web, gpu, old
	press(m, "\r")
	press(m, "]")
	press(m, "]")
	// Down and j scroll without switching VMs; Enter does not exit Details.
	if a := press(m, "\x1b[B"); a != nil || m.infoVM != "web" || m.infoSec != detReach {
		t.Fatalf("Down switched VM or left section: vm=%q sec=%d act=%+v", m.infoVM, m.infoSec, a)
	}
	press(m, "\r")
	if m.mode != modeInfo {
		t.Fatalf("Enter exited Details: mode=%v", m.mode)
	}
	// > and < switch VMs deliberately while keeping the same section.
	a := press(m, ">")
	if m.mode != modeInfo || m.infoSec != detReach || m.infoVM != "gpu" || a == nil || a.Req.Name != "gpu" {
		t.Fatalf(">: mode %v section %d vm %q act %+v", m.mode, m.infoSec, m.infoVM, a)
	}
	press(m, "<")
	if m.infoVM != "web" || m.infoSec != detReach {
		t.Fatalf("<: vm %q section %d", m.infoVM, m.infoSec)
	}
	// Overview feeds its full page into pageWindow so 80x16 scrolls cleanly instead of truncating.
	m = detailModel()
	m.w, m.h = 80, 16
	m.openInfo()
	m.infoSec = detOverview
	first := plainScreen(m)
	if strings.Contains(first, "Terminal too short") {
		t.Fatalf("Overview truncated instead of scrolling at 80x16:\n%s", first)
	}
	press(m, "j")
	if m.infoTop != 1 {
		t.Fatalf("j on Overview did not scroll: infoTop=%d", m.infoTop)
	}
	// Resources labels web.scuro as Hostname and cid as VSOCK CID.
	m.w, m.h = 100, 35
	m.infoSec = detResources
	m.infoTop = 0
	res := plainScreen(m)
	if !strings.Contains(res, "Hostname") || !strings.Contains(res, "web.scuro") || !strings.Contains(res, "VSOCK CID") {
		t.Fatalf("Resources labels:\n%s", res)
	}
	// Clicking "> Next VM" in the footer switches to the next VM, not the previous one.
	m = testModel()
	m.w, m.h = 120, 24
	press(m, "\r")
	click(m, m.h-1, "> Next VM")
	if m.infoVM != "gpu" {
		t.Fatalf("clicking > Next VM switched to %q, want gpu", m.infoVM)
	}
	// If the VM being viewed in Logs disappears, > returns to Machines instead of selecting another VM.
	m = testModel()
	press(m, "l")
	m.vms = m.vms[1:] // remove "web"
	press(m, ">")
	if m.mode != modeList || !strings.Contains(m.status, "no longer in the list") {
		t.Fatalf("> in Logs after VM vanished: mode=%v status=%q", m.mode, m.status)
	}
}

func TestDetailQuestionsReturnToTheDetails(t *testing.T) {
	m := detailModel()
	m.infoSec = detReach
	press(m, "s")
	if m.mode != modeConfirm || m.confirmBack != modeInfo {
		t.Fatalf("s: mode %v back %v", m.mode, m.confirmBack)
	}
	press(m, "n")
	if m.mode != modeInfo || m.infoSec != detReach {
		t.Fatalf("after n: mode %v section %d", m.mode, m.infoSec)
	}
	press(m, "c")
	if m.mode != modeText || m.text.back != modeInfo {
		t.Fatalf("c: mode %v back %v", m.mode, m.text.back)
	}
	press(m, "\x1b")
	if m.mode != modeInfo {
		t.Fatalf("Esc from the name: %v", m.mode)
	}
	press(m, "a")
	if m.mode != modeMenu || m.menu.back != modeInfo {
		t.Fatalf("a: mode %v back %v", m.mode, m.menu.back)
	}
	press(m, "\x1b")
	if m.mode != modeInfo {
		t.Fatalf("Esc from the menu: %v", m.mode)
	}
}

func TestAccessSection(t *testing.T) {
	m := detailModel()
	m.infoSec = detReach
	m.h = 90
	out := plainRender(m)
	for _, want := range []string{
		"ACCESS", "3 destinations", "A read-only rule still sends data", "This host and 1 VM route", "worker on port 8080",
		"Host Exec", "Not Allowed", "10 GiB Scratch · models · data", "A stop clears the scratch disk",
		"Sent to host.scuro by the router", "On Restart", "No Change",
		"INTERNET", "api.example.com", "Read-only", "Service on this host",
		"VM ROUTES", "From host", "Open", "db does not allow web", "Destination unavailable", "Caller unavailable",
		"CREDENTIALS", "host-llm", "Authorization",
		"May Open", "Ports 22, 8080", "Port 8080 on 127.0.0.1:18080",
		"Connects", "20/s burst 40", "Download 95 of 100 MiB",
		"BLOCKED AND FAILED", "2 times",
		"The policy allows pypi.org on port 80, not on port 443.",
		"no VM called cache is visible to this user",
		"Port 25 is blocked for every VM",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Access lacks %q:\n%s", want, out)
		}
	}
	// The same refusal twice is one row.
	if strings.Count(out, "pypi.org:443") != 1 {
		t.Errorf("a repeated refusal must be one row:\n%s", out)
	}
	// No policy rules: the section says so rather than showing an empty table.
	m.info.Egress, m.info.Routes, m.info.Listen, m.info.Secrets, m.info.Denied = nil, nil, nil, nil, nil
	m.net = nil
	out = plainRender(m)
	if !strings.Contains(out, "No Internet destinations allowed") || !strings.Contains(out, "None") {
		t.Errorf("empty Access:\n%s", out)
	}
}

func TestAccessWaitsForThePolicy(t *testing.T) {
	m := detailModel()
	m.infoSec, m.info = detReach, nil
	if out := plainRender(m); !strings.Contains(out, "Loading...") {
		t.Errorf("before the answer:\n%s", out)
	}
	m.infoErr = "no VM called web"
	if out := plainRender(m); !strings.Contains(out, "Cannot read the policy details: no VM called web") {
		t.Errorf("after an error:\n%s", out)
	}
	// The policy answer asks for the routes when they are not known yet.
	m = detailModel()
	m.infoSec, m.netLoaded = detReach, false
	next := m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: helperipc.OpInfo, Name: "web"}}, resp: &helperipc.Response{Info: m.info}})
	if next == nil || next.Req.Op != helperipc.OpNetwork {
		t.Errorf("the routes were not asked for: %+v", next)
	}
}

// A rule for any public site is the one that a refused name is measured by.
func TestExplainDenialUnderAnySite(t *testing.T) {
	d := &helperipc.VMDetail{Egress: []string{"*:22,443"}, FullInternet: true}
	for _, c := range []struct{ dest, want string }{
		{"example.org:8443", "The policy allows any public site on port 22, 443, not on port 8443."},
		{"93.184.216.34:443", "No rule of the policy names 93.184.216.34."},
		{"host.scuro:22", "No rule of the policy names host.scuro."},
	} {
		if got := explainDenial(helperipc.DeniedInfo{Dest: c.dest, Reason: "Not allowed by the policy"}, d, "web", nil, true); got != c.want {
			t.Errorf("%s: %q", c.dest, got)
		}
	}
}

func TestExplainDenial(t *testing.T) {
	d := &helperipc.VMDetail{
		Egress: []string{"api.example.com:443,8443", "pypi.org:80 (read-only)"}, ConnRate: "20/s burst 40", InspectRPM: 120,
		BudgetResets: "Midnight UTC",
	}
	routes := []app.RouteRow{
		{From: "web", To: "db", Port: 5432, Status: app.StatusBlocked, Note: "db does not allow web"},
		{From: "web", To: "q", Port: 1, Status: app.StatusBlocked, Note: "q does not serve this port"},
		{From: "web", To: "e", Port: 2, Status: app.StatusBlocked, Note: "End-to-end encryption differs"},
		{From: "web", To: "up", Port: 3, Status: app.StatusAgreed},
		{From: "web", To: "ok", Port: 4, Status: app.StatusOpen},
	}
	const blocked = "The networking of this VM was blocked"
	for _, c := range []struct{ dest, reason, want string }{
		{"api.example.com:80", "Not allowed by the policy", "allows api.example.com on port 443, 8443, not on port 80"},
		{"other.org:443", "Not allowed by the policy", "No rule of the policy names other.org"},
		{"pypi.org:80", "Not allowed by the policy", "The policy allows it now"},
		{"x:25", "Port is always blocked", "Port 25 is blocked for every VM"},
		{"db:5432", "Route not allowed", "db does not accept this VM on port 5432"},
		{"q:1", "Route not allowed", "q does not serve port 1"},
		{"e:2", "Route not allowed", "end-to-end encryption is not set the same"},
		{"up:3", "Route not allowed", "up is not running"},
		{"ok:4", "Route not allowed", "agree now"},
		{"zz:9", "Route not allowed", "has no route to zz on port 9"},
		{"-", "Connect rate exceeded", "20/s burst 40"},
		{"pypi.org:80", "A network block is active for this VM", blocked},
		{"pypi.org:80", "Workload networking is blocked by host controls", blocked}, // from a v0.1.0-alpha.4 daemon
		{"-", "Byte budget used up", "resets at: Midnight UTC"},
		{"pypi.org:80", "Request cap per host reached", "inspection limit (120 per minute)"},
		{"pypi.org:80", "A request body is not allowed", "pypi.org is read-only"},
		{"h:443", "Credential swap: no such secret", "credential rule for h"},
		{"x:1", "Something else entirely", ""},
	} {
		got := explainDenial(helperipc.DeniedInfo{Dest: c.dest, Reason: c.reason}, d, "web", routes, true)
		if c.want == "" && got != "" || !strings.Contains(got, c.want) {
			t.Errorf("%s / %s: %q, want %q", c.dest, c.reason, got, c.want)
		}
	}
	// Without the other VMs' rules the route text stays general.
	if got := explainDenial(helperipc.DeniedInfo{Dest: "db:5432", Reason: "Route not allowed"}, d, "web", nil, false); !strings.Contains(got, "agreement of the other VM") {
		t.Errorf("routes not loaded: %q", got)
	}
	if got := explainDenial(helperipc.DeniedInfo{Dest: "x:1", Reason: "Not allowed by the policy"}, &helperipc.VMDetail{}, "web", nil, true); !strings.Contains(got, "no internet access") {
		t.Errorf("no rules: %q", got)
	}
}

func checkOf(cs []secCheck, name string) secCheck {
	for _, c := range cs {
		if c.name == name {
			return c
		}
	}
	return secCheck{}
}

func TestSecurityStatesNameTheirEvidence(t *testing.T) {
	m := detailModel()
	v, _ := m.selected()
	d := m.info
	cs := m.securityChecks(v, d)
	if c := checkOf(cs, "Channel"); c.state != evVerified || c.source != "Host observation" {
		t.Errorf("channel: %+v", c)
	}
	if c := checkOf(cs, "TPM"); c.state != evPending {
		t.Errorf("measured boot before any quote must be pending: %+v", c)
	}
	if c := checkOf(cs, "E2E"); c.state != evConfigured {
		t.Errorf("e2e is configured, not verified: %+v", c)
	}
	if c := checkOf(cs, "Isolation"); c.state != evVerified || c.source != "Guest report" {
		t.Errorf("isolation: %+v", c)
	}

	// An attestation of this session verifies the boot, until the VM restarts.
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: opAttest, Name: "web"}, Tgt: app.Target{Name: "web", State: "running", Pid: v.PID}},
		resp: &helperipc.Response{Log: "Verified web: the TPM quote is fresh and the image matches"}, ok: true})
	if c := checkOf(m.securityChecks(v, d), "TPM"); c.state != evVerified || !strings.HasPrefix(c.source, "TPM quote") {
		t.Errorf("after attesting: %+v", c)
	}
	m.infoSec = detSecurity
	if out := plainRender(m); !strings.Contains(out, "the TPM quote is fresh") {
		t.Errorf("the attestation is not shown:\n%s", out)
	}
	restarted := v
	restarted.PID++
	if c := checkOf(m.securityChecks(restarted, d), "TPM"); c.state != evPending {
		t.Errorf("a quote of an earlier process must not count: %+v", c)
	}
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: opAttest, Name: "web"}, Tgt: app.Target{Pid: v.PID}},
		resp: &helperipc.Response{Log: "Attestation of web failed: the quote is stale"}, ok: false})
	if c := checkOf(m.securityChecks(v, d), "TPM"); c.state != evFailed {
		t.Errorf("a failed attestation: %+v", c)
	}

	// Switched off by the policy, and not there, are different things.
	off := v
	off.Channel, off.TPM, off.EndToEnd, off.Scratch = "plaintext", "", "", helperipc.ScratchPlain
	off.Stats = nil
	d2 := *d
	d2.SecureChannel, d2.BootTPM, d2.EndToEnd = "off", "required", "off"
	cs = m.securityChecks(off, &d2)
	if c := checkOf(cs, "Channel"); c.state != evDisabled || c.source != "Policy" {
		t.Errorf("channel off by policy: %+v", c)
	}
	if c := checkOf(cs, "TPM"); c.state != evUnavail {
		t.Errorf("a required TPM that is missing: %+v", c)
	}
	if c := checkOf(cs, "Isolation"); c.state != evUnavail {
		t.Errorf("isolation without a report: %+v", c)
	}
	// An imported disk has no agent: not applicable.
	off.NoAgent, d2.BootTPM = true, "default"
	if c := checkOf(m.securityChecks(off, &d2), "Isolation"); c.state != evNA {
		t.Errorf("no agent: %+v", c)
	}
	// A stopped VM has nothing to check yet.
	stopped := v
	stopped.State = helperipc.StateStopped
	for _, c := range m.securityChecks(stopped, d) {
		if c.state != evStopped {
			t.Errorf("stopped: %+v", c)
		}
	}
}

func TestResourcesSection(t *testing.T) {
	m := detailModel()
	m.infoSec = detResources
	out := plainRender(m)
	for _, want := range []string{"ALLOCATED BY THE POLICY", "IN USE (GUEST REPORT)", "ON THIS HOST", "VOLUMES", "900M of 4.0G", "models at /models", "pid 4242", "cid 7"} {
		if !strings.Contains(out, want) {
			t.Errorf("Resources lacks %q:\n%s", want, out)
		}
	}
	m.sel = 2 // old: stopped
	m.infoVM = "old"
	if out := plainRender(m); !strings.Contains(out, "Not running") {
		t.Errorf("a stopped VM has nothing in use:\n%s", out)
	}
}

func TestLongSectionsScroll(t *testing.T) {
	m := detailModel()
	m.w, m.h = 80, 24
	m.infoSec = detReach
	first := plainRender(m)
	if !strings.Contains(first, "Lines 1 to") {
		t.Fatalf("a long section must say which lines show:\n%s", first)
	}
	press(m, "\x1b[6~") // PgDn
	if m.infoTop == 0 {
		t.Fatal("PgDn did not scroll")
	}
	out := plainRender(m)
	if strings.Contains(out, "Lines 1 to") || !strings.Contains(out, "CREDENTIALS") {
		t.Errorf("after PgDn:\n%s", out)
	}
	press(m, "\x1b[F") // End
	out = plainRender(m)
	if !strings.Contains(out, "of 54") || !strings.Contains(out, "BLOCKED AND FAILED") || m.infoTop == 0 {
		t.Errorf("End:\n%s", out)
	}
	press(m, "\x1b[H") // Home
	if m.infoTop != 0 {
		t.Errorf("Home: %d", m.infoTop)
	}
	// A new section starts at its top.
	press(m, "\x1b[6~")
	press(m, "]")
	if m.infoTop != 0 {
		t.Errorf("a new section keeps the scroll position: %d", m.infoTop)
	}
}

func TestDetailKeyLineAndHelp(t *testing.T) {
	m := detailModel()
	for sec := detOverview; sec <= detResources; sec++ {
		m.infoSec = sec
		for _, w := range []int{140, 100, 80, 60} {
			h := m.keyHint(w)
			if !strings.Contains(h, "Section") || !strings.Contains(h, "Esc Back") {
				t.Errorf("section %d at %d columns: %q", sec, w, h)
			}
			if n := len([]rune(h)); n+1 > w {
				t.Errorf("section %d at %d columns is %d wide: %q", sec, w, n, h)
			}
		}
	}
	m.infoSec = detSecurity
	if h := m.keyHint(140); !strings.Contains(h, "t Attest") {
		t.Errorf("Security key line: %q", h)
	}
	m.readOnly = true
	if h := m.keyHint(140); strings.Contains(h, "t Attest") {
		t.Errorf("read-only Security key line: %q", h)
	}
	hm := testModel()
	hm.w, hm.h = 160, 40
	press(hm, "\r?")
	if hm.mode != modeHelp || hm.helpBack != modeInfo {
		t.Fatalf("? on the details: mode %v, back to %v", hm.mode, hm.helpBack)
	}
	help := plainRender(hm)
	for _, want := range []string{"Overview, Live View, Reach, Security, Resources and Logs", "PgUp/PgDn, Home/End"} {
		if !strings.Contains(help, want) {
			t.Errorf("help lacks %q", want)
		}
	}
}

func TestDetailPositionAndLogsFromDetails(t *testing.T) {
	m := detailModel()
	m.infoSec = detSecurity
	if got := m.position(); got != "Machines › All › web › Security" {
		t.Errorf("position %q", got)
	}
	// The log of a VM the filter hides is not opened from another section.
	m.mode, m.logsVM = modeLogs, "ghost"
	if a := press(m, "]"); a != nil || m.mode != modeLogs || !m.statusE {
		t.Errorf("a VM that is not shown: mode %v act %+v %q", m.mode, a, m.status)
	}
}
