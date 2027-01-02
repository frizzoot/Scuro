package dashboard

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"scuro/internal/app"
	"scuro/internal/helperipc"
)

func testModel() *dashModel {
	m := &dashModel{w: 100, h: 20, now: time.Unix(1000, 0)}
	m.setVMs([]helperipc.VMInfo{
		{Name: "web", State: helperipc.StateRunning, Image: "base", Started: 900, Channel: "secure", Owner: "agent"},
		{Name: "gpu", State: helperipc.StatePaused, Image: "gpu", Started: 900, Channel: "plaintext", Owner: "agent"},
		{Name: "old", State: helperipc.StateStopped, Image: "base", Owner: "agent"},
	})
	return m
}

var errTest = errors.New("no user session")

func TestParseKeys(t *testing.T) {
	cases := []struct {
		in   string
		want []dashKey
	}{
		{"\x1b[A", []dashKey{{code: keyUp}}},
		{"\x1bOB", []dashKey{{code: keyDown}}},
		{"\x1b[1;5A", []dashKey{{code: keyUp}}},
		{"\x1b[6~", []dashKey{{code: keyPgDn}}},
		{"\x1b", []dashKey{{code: keyEsc}}},
		{"\r", []dashKey{{code: keyEnter}}},
		{"\x03", []dashKey{{code: keyQuit}}},
		{"sy", []dashKey{{code: keyRune, r: 's'}, {code: keyRune, r: 'y'}}},
		{"\x1b[", nil},
	}
	for _, c := range cases {
		got := parseKeys([]byte(c.in))
		if len(got) != len(c.want) {
			t.Fatalf("%q: got %v want %v", c.in, got, c.want)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%q: got %v want %v", c.in, got, c.want)
			}
		}
	}
}

func press(m *dashModel, s string) *app.DashAction {
	var act *app.DashAction
	for _, k := range parseKeys([]byte(s)) {
		if a := m.key(k); a != nil {
			act = a
		}
	}
	return act
}

func TestStopNeedsConfirm(t *testing.T) {
	m := testModel()
	if a := press(m, "s"); a != nil || m.mode != modeConfirm {
		t.Fatalf("stop must ask first: act=%v mode=%v", a, m.mode)
	}
	if a := press(m, "n"); a != nil || m.mode != modeList {
		t.Fatalf("n must cancel")
	}
	press(m, "s")
	a := press(m, "y")
	if a == nil || a.Req.Op != helperipc.OpStop || a.Req.Name != "web" || a.Req.Force {
		t.Fatalf("bad action %+v", a)
	}
	if m.busy == "" {
		t.Fatal("busy not set")
	}
	// A second action while one runs is refused.
	press(m, "p")
	if a := press(m, "p"); a != nil {
		t.Fatalf("second action should wait, got %+v", a)
	}
}

func TestStateKeys(t *testing.T) {
	m := testModel()
	press(m, "j") // gpu, paused
	if a := press(m, "p"); a == nil || a.Req.Op != helperipc.OpResume {
		t.Fatalf("p on paused should resume: %+v", a)
	}
	m.busy = ""
	press(m, "j") // old, stopped
	if a := press(m, "\r"); a == nil || a.Req.Op != helperipc.OpInfo || m.mode != modeInfo {
		t.Fatalf("Enter on stopped should open its details: %+v", a)
	}
	m.mode = modeList
	if a := press(m, "b"); a == nil || a.Req.Op != helperipc.OpStartSaved {
		t.Fatalf("b on stopped should start: %+v", a)
	}
	m.busy = ""
	if a := press(m, "s"); a != nil || !m.statusE {
		t.Fatalf("stop on stopped VM must be refused with an error")
	}
	// Remove reads what goes and what stays, then asks with it.
	a := press(m, "d")
	if a == nil || a.Req.Op != opRemovalReview || !a.Local || a.Req.Name != "old" || m.mode != modeList {
		t.Fatalf("rm must read the review first: %+v mode %v", a, m.mode)
	}
	review := app.ReviewRemoval("old", app.RemovalFacts{VMs: []helperipc.VMInfo{{Name: "old", State: helperipc.StateStopped, Image: "base"}},
		Vaults: []helperipc.VaultInfo{{Name: "old", MiB: 4096}}, Disks: []helperipc.DiskInfo{}, Projects: []app.ProjectResult{}})
	m.result(dashResult{act: *a, resp: &helperipc.Response{}, removal: &review})
	if m.mode != modeMenu || m.menu.sel != 0 || m.menu.items[0].label != "Cancel" || !strings.Contains(strings.Join(m.menu.info, "\n"), "Kept, 4 GiB") {
		t.Fatalf("rm must ask with the review, Cancel first: mode %v menu %+v", m.mode, m.menu)
	}
	labels := []string{}
	for _, it := range m.menu.items {
		labels = append(labels, it.label)
	}
	if strings.Join(labels, ",") != "Cancel,Save Policy,Remove" || !m.menu.items[2].danger {
		t.Fatalf("choices %v", labels)
	}
	m.w, m.h = 120, 40
	plainRender(m) // every line of the review is shown before it can be accepted
	m.menu.sel = 2
	rm := press(m, "\r")
	if rm == nil || rm.Req.Op != helperipc.OpRemove || rm.Req.Name != "old" || !rm.Local || !slices.Equal(rm.Argv, reviewedRows(review.Rows())) {
		t.Fatalf("bad rm action %+v (%s) mode %v", rm, m.status, m.mode)
	}
	// Save Policy saves first, then asks again; Cancel keeps the VM.
	m.busy = ""
	m.mode = modeList
	a = press(m, "d")
	m.result(dashResult{act: *a, resp: &helperipc.Response{}, removal: &review})
	plainRender(m)
	m.menu.sel = 1
	keep := press(m, "\r")
	if keep == nil || keep.Req.Op != opPolicyKeep || keep.Req.Name != "old" {
		t.Fatalf("save policy %+v", keep)
	}
	again := m.result(dashResult{act: *keep, resp: &helperipc.Response{}, path: "/p/old.json"})
	if again == nil || again.Req.Op != opRemovalReview || !strings.Contains(m.status, "/p/old.json") {
		t.Fatalf("after the save: %+v %q", again, m.status)
	}
	m.result(dashResult{act: *again, resp: &helperipc.Response{}, removal: &review})
	if press(m, "\r"); m.mode != modeList || m.busy != "" {
		t.Fatalf("Cancel: mode %v busy %q", m.mode, m.busy)
	}
}

func TestResultKeepsSelection(t *testing.T) {
	m := testModel()
	press(m, "j")
	m.setVMs([]helperipc.VMInfo{{Name: "new"}, {Name: "web"}, {Name: "gpu"}})
	if v, _ := m.selected(); v.Name != "gpu" {
		t.Fatalf("selection moved to %s", v.Name)
	}
	m.busy = "x"
	act := m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: helperipc.OpStop}, Done: "stopped web"}, resp: &helperipc.Response{Error: "not your VM"}})
	if m.busy != "" || !m.statusE || !strings.Contains(m.status, "Not your VM") {
		t.Fatalf("daemon refusal must show as error: %q", m.status)
	}
	if act == nil || act.Req.Op != helperipc.OpList {
		t.Fatal("should refresh after an action")
	}
}

func TestRenderFitsAndIsSafe(t *testing.T) {
	m := testModel()
	m.color = true
	sgr := regexp.MustCompile("\x1b\\[[0-9;]*m")
	m.vms[0].Name = "evil\x1b[2J\x07name"
	m.mode, m.logsVM, m.logs = modeLogs, "web", "boot ok\n\x1b]0;pwn\x07line two\n"
	for _, mode := range []dashMode{modeList, modeLogs, modeHelp, modeNet} {
		m.mode = mode
		for _, size := range [][2]int{{100, 20}, {30, 8}, {10, 3}} {
			m.w, m.h = size[0], size[1]
			out := m.render()
			out = sgr.ReplaceAllString(out, "") // our own styling is the only escape allowed
			if strings.Count(out, "\n")+1 != max(m.h, 6) {
				t.Errorf("mode %d size %v: %d lines", mode, size, strings.Count(out, "\n")+1)
			}
			if strings.ContainsAny(strings.ReplaceAll(out, "\n", ""), "\x07\x1b") {
				t.Errorf("mode %d size %v: control character reached the screen: %q", mode, size, out)
			}
			for _, l := range strings.Split(out, "\n") {
				if utf8.RuneCountInString(l) > max(m.w, 20) {
					t.Errorf("line too wide (%d): %q", utf8.RuneCountInString(l), l)
				}
			}
		}
	}
}

func TestRenderEscapesOnlyOurs(t *testing.T) {
	m := testModel()
	m.color = true
	m.set.Theme = themeTerminal
	out := m.render()
	if !strings.Contains(out, stRev) {
		t.Fatal("selected row should be highlighted")
	}
	m.color = false
	if strings.Contains(m.render(), "\x1b[33m") {
		t.Fatal("NO_COLOR: no colours expected")
	}
}

func TestForwardsPanel(t *testing.T) {
	m := testModel()
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: opForwards}}, fwds: []app.ForwardRow{
		{Name: "web", Port: "8080", State: "active/running", Listen: "127.0.0.1:8080"},
		{Name: "web", Port: "22", State: "active/running", Listen: "127.0.0.1:2200"},
		{Name: "ev\x1bil", Port: "1", State: "x", Listen: "-"},
	}})
	out := m.render()
	if !strings.Contains(out, "FWD") || strings.Contains(out, "FORWARDS") {
		t.Errorf("the list shows the FWD count but no forwards block:\n%s", out)
	}
	press(m, "f")
	if m.mode != modeNet || m.netSec != secForwards {
		t.Fatal("f must open the forwards section of the Network screen")
	}
	out = m.render()
	for _, want := range []string{"Forwards", "127.0.0.1:8080", "127.0.0.1:2200"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "ev\x1bil") {
		t.Error("escape from forward name reached the screen")
	}
	if strings.Count(out, "\n")+1 != m.h {
		t.Errorf("screen height changed: %d lines", strings.Count(out, "\n")+1)
	}
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: opForwards}}, err: app.ErrForwardAddresses{Err: errTest},
		fwds: []app.ForwardRow{{Name: "web", Port: "8080", State: "active/running", Listen: "-"}}})
	out = m.render()
	if !strings.Contains(out, "web") || !strings.Contains(out, "The addresses and keys of the forwards") || strings.Contains(out, "Cannot list") || strings.Count(out, "\n")+1 != m.h {
		t.Errorf("a list without the addresses:\n%s", out)
	}
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: opForwards}}, err: errTest})
	if !strings.Contains(m.render(), "Cannot list forwards") {
		t.Error("error should show on the screen")
	}
	press(m, "2")
	if m.mode != modeList {
		t.Fatal("2 must go back to the VMs")
	}
	// Force off is S.
	if a := press(m, "S"); a != nil || m.mode != modeConfirm {
		t.Fatalf("S must ask before turning off: %+v", a)
	}
	if a := press(m, "y"); a == nil || !a.Req.Force {
		t.Fatalf("S must force: %+v", a)
	}
}

func TestInfoScreen(t *testing.T) {
	m := testModel()
	// i opens the screen and asks for the policy of the selected VM.
	a := press(m, "i")
	if m.mode != modeInfo || a == nil || a.Req.Op != helperipc.OpInfo || a.Req.Name != "web" {
		t.Fatalf("i: mode=%v act=%+v", m.mode, a)
	}
	// > moves to the next VM and asks again; j scrolls without switching VMs.
	press(m, "j")
	if m.infoVM != "web" {
		t.Fatalf("j in info switched VM to %q", m.infoVM)
	}
	a = press(m, ">")
	if m.mode != modeInfo || a == nil || a.Req.Name != "gpu" {
		t.Fatalf("> in info: mode=%v act=%+v", m.mode, a)
	}
	m.result(dashResult{act: *a, resp: &helperipc.Response{Info: &helperipc.VMDetail{
		VCPUs: 2, MemoryMiB: 2048, Tier: "native", GPUMode: "vfio", GPUDevices: []string{"0000:01:00.0"},
		Egress: []string{"ev\x1bil.example:443 (read-only)", "a:1", "b:2", "c:3", "d:4", "e:5"}, Secrets: []string{"KEY -> h via Authorization"},
		SecureChannel: "default", EndToEnd: "off", ScratchEnc: "default", VaultSeal: "default", BootTPM: "required",
		VRAMWipe: "default", Rollback: "default", ConnRate: "20/s burst 40",
		Budget: []string{"Upload 12 of 100 MiB"}, BudgetState: "ok", BudgetResets: "15:00 UTC",
		Denied:     []helperipc.DeniedInfo{{At: 1700000000, Dest: "evil\x1b.example:443", Reason: "Not allowed by the policy"}},
		PolicyHash: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}}})
	m.color = true
	sgr := regexp.MustCompile("\x1b\\[[0-9;]*m")
	for _, size := range [][2]int{{140, 30}, {100, 24}, {60, 40}, {30, 8}, {10, 3}} {
		m.w, m.h = size[0], size[1]
		out := sgr.ReplaceAllString(m.render(), "")
		if strings.Count(out, "\n")+1 != max(m.h, 6) {
			t.Errorf("size %v: %d lines", size, strings.Count(out, "\n")+1)
		}
		if strings.ContainsAny(strings.ReplaceAll(out, "\n", ""), "\x07\x1b") {
			t.Errorf("size %v: control character on screen", size)
		}
		for _, l := range strings.Split(out, "\n") {
			if utf8.RuneCountInString(l) > max(m.w, 20) {
				t.Errorf("size %v: line too wide: %q", size, l)
			}
		}
	}
	m.w, m.h = 140, 26
	out := sgr.ReplaceAllString(m.render(), "")
	for _, want := range []string{"STATUS", "SECURITY", "RESOURCES", "NETWORK", "0000:01:00.0", "+2 more", "Policy: Required", "sha256:0123456789ab"} {
		if !strings.Contains(out, want) {
			t.Errorf("detail screen lacks %q:\n%s", want, out)
		}
	}
	m.w, m.h = 140, 50
	out = sgr.ReplaceAllString(m.render(), "")
	for _, want := range []string{"Upload 12 of 100 MiB", "Resets", "15:00 UTC", "evil?.example:443", "Not allowed by the policy"} {
		if !strings.Contains(out, want) {
			t.Errorf("detail screen lacks %q:\n%s", want, out)
		}
	}
	// A stopped VM works too, and Esc goes back.
	press(m, "j")
	m.w, m.h = 100, 24
	_ = m.render()
	press(m, "\x1b")
	if m.mode != modeList {
		t.Fatal("Esc must leave the detail screen")
	}
}

func TestStateChangesShowInStatusLine(t *testing.T) {
	m := testModel()
	m.setVMs([]helperipc.VMInfo{
		{Name: "web", State: helperipc.StateStopped},
		{Name: "gpu", State: helperipc.StatePaused},
		{Name: "old", State: helperipc.StateStopped},
	})
	if m.status != "web: running → stopped" || m.statusE {
		t.Fatalf("status = %q", m.status)
	}
	// A message already showing is never replaced.
	m.say("Stopped web", false)
	m.setVMs([]helperipc.VMInfo{{Name: "web", State: helperipc.StateRunning}})
	if m.status != "Stopped web" {
		t.Fatalf("status replaced: %q", m.status)
	}
}

func TestInfoPanelOrder(t *testing.T) {
	sgr := regexp.MustCompile("\x1b\\[[0-9;]*m")
	m := testModel()
	m.mode = modeInfo
	pos := func(w int) (sec, stat int) {
		m.w, m.h = w, 60
		out := sgr.ReplaceAllString(strings.Join(m.infoLines(w, 60), "\n"), "")
		return strings.Index(out, "SECURITY"), strings.Index(out, "STATUS")
	}
	if sec, stat := pos(60); sec < 0 || stat > sec {
		t.Errorf("one column: STATUS must come first (status %d, security %d)", stat, sec)
	}
	if sec, stat := pos(110); sec < 0 || stat > sec {
		t.Errorf("two columns: STATUS must come first (status %d, security %d)", stat, sec)
	}
}

func TestDetailBlockLabelsMatchPanels(t *testing.T) {
	sgr := regexp.MustCompile("\x1b\\[[0-9;]*m")
	m := testModel()
	out := sgr.ReplaceAllString(strings.Join(m.detailLines(100), "\n"), "")
	for _, want := range []string{" Security ", "Channel Secure", "TPM ", "E2E ", " Host ", "CID ", "PID ", "Owner agent"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func plainScreen(m *dashModel) string {
	return regexp.MustCompile("\x1b\\[[0-9;]*m").ReplaceAllString(m.render(), "")
}

// scanPolicies reads the policy files of one directory.
func scanPolicies(dir string) []app.PolFile {
	files, _ := app.ScanPolicyDirs([]string{dir})
	return files
}

// inputLine is the line shown while a secret is typed.
func inputLine(m *dashModel) string {
	line, _ := m.inputField()
	return line
}

// The count in the header covers every VM, not only the section on screen.
func TestHeaderCountsAllVMs(t *testing.T) {
	m := testModel()
	for _, sec := range []int{listAll, listStopped} {
		m.listSec = sec
		m.setVMs(m.allVMs)
		if got := m.counts(); got != "1 running, 1 paused, 1 stopped" {
			t.Errorf("section %d: %q", sec, got)
		}
	}
	m.listSec = listAll
	m.setFilter("web")
	if got := m.counts(); got != "1 running, 1 paused, 1 stopped" {
		t.Errorf("with a filter: %q", got)
	}
}

// A narrow list shows the label alone, or the hostname alone when two VMs
// have the same label.
func TestNarrowListShowsLabelOrHostname(t *testing.T) {
	m := testModel()
	m.w = 80
	m.setVMs([]helperipc.VMInfo{
		{Name: "reports-1", Label: "Reports", State: helperipc.StateRunning, Image: "debian-analysis"},
		{Name: "web-1", Label: "Web", State: helperipc.StateRunning, Image: "debian-analysis"},
		{Name: "web-2", Label: "Web", State: helperipc.StateRunning, Image: "a-much-longer-image-name"},
	})
	for i := range m.allVMs {
		m.allVMs[i].Label += " quarterly"
	}
	m.setVMs(m.allVMs)
	out := plainScreen(m)
	for _, want := range []string{"Reports quarterly ", "web-1 ", "web-2 "} {
		if !strings.Contains(out, want) {
			t.Errorf("list lacks %q:\n%s", want, out)
		}
	}
	// Check the VM rows (below the 3-row header) for cut "(hostname)" fragments.
	body := strings.Join(strings.Split(out, "\n")[3:], "\n")
	if strings.Contains(body, "(") {
		t.Errorf("a cut hostname shows:\n%s", body)
	}
}
