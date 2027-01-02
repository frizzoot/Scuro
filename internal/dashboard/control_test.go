package dashboard

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"scuro/internal/app"
	"scuro/internal/helperipc"
)

func TestControlSettingsConfirmsBothDirectionsAndReadOnly(t *testing.T) {
	m := testModel()
	a := m.gotoKey('!')
	if a == nil || a.Req.Op != helperipc.OpControlStatus {
		t.Fatal("did not request live status")
	}
	m.result(dashResult{act: *a, resp: &helperipc.Response{Control: &helperipc.ControlStatus{Durable: true, VM: []helperipc.ControlVM{{Name: "web", GPU: true, State: helperipc.StateRunning}}}}})
	saved := m.set
	for _, i := range []int{1, 2} {
		m.mode = modeSettings
		m.controlSel = i
		if a := press(m, "\r"); a != nil || m.mode != modeConfirm || m.confirm == nil {
			t.Fatal("change skipped confirmation")
		}
		if i == 2 && !strings.Contains(m.prompt, "GPU") {
			t.Fatal("missing GPU limit")
		}
		if a := press(m, "n"); a != nil || m.mode != modeSettings {
			t.Fatal("cancel executed action")
		}
	}
	m.controlSel = 1
	press(m, "\r")
	if a := press(m, "y"); a == nil || a.Req.ControlAction != helperipc.ControlNetworkBlock {
		t.Fatal("confirmation did not dispatch control")
	}
	m.busy = ""
	m.mode = modeSettings
	m.control.Network = true
	press(m, "\r")
	if m.confirm.Req.ControlAction != helperipc.ControlNetworkRestore {
		t.Fatal("missing restore confirmation")
	}
	press(m, "n")
	m.controlSel = 2
	m.control.VMs = true
	press(m, "\r")
	if m.confirm.Req.ControlAction != helperipc.ControlVMsResume {
		t.Fatal("missing resume confirmation")
	}
	press(m, "n")
	m.readOnly = true
	for _, i := range []int{1, 2} {
		m.controlSel = i
		if a := press(m, "\r"); a != nil || m.mode == modeConfirm {
			t.Fatal("read-only change allowed")
		}
	}
	if m.set != saved {
		t.Fatal("daemon controls changed dashboard preferences")
	}
	if !readOnlyOps[helperipc.OpControlStatus] || readOnlyOps[helperipc.OpControl] {
		t.Fatal("incorrect read-only boundary")
	}
}

func TestControlSettingsStatusRenderingAndScope(t *testing.T) {
	m := testModel()
	m.gotoKey('!')
	m.control = &helperipc.ControlStatus{Durable: true, VMs: true, TrafficBlocked: true, HostVMs: true, Releasing: true, VM: []helperipc.ControlVM{{Name: "bad\x1b[2J", State: helperipc.StatePaused, Problem: "QMP unavailable"}}}
	for _, size := range [][2]int{{120, 24}, {80, 18}, {40, 10}, {20, 6}} {
		m.w, m.h = size[0], size[1]
		m.color = false
		out := regexp.MustCompile("\x1b\\[[0-9;]*m").ReplaceAllString(m.render(), "")
		if strings.Count(out, "\n")+1 != size[1] {
			t.Fatal("wrong screen height")
		}
		for _, line := range strings.Split(out, "\n") {
			if utf8.RuneCountInString(line) > size[0] || strings.ContainsRune(line, '\x1b') {
				t.Fatalf("unsafe or oversized line: %q", line)
			}
		}
	}
	m.w, m.h = 120, 24
	out := regexp.MustCompile("\x1b\\[[0-9;]*m").ReplaceAllString(m.render(), "")
	for _, want := range []string{"[6 Host]", "[Controls]", "3 controls", "Networking", "VMs", "ACTION", "Review Resume", "Resume incomplete", "QMP unavailable", "network blocked"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	press(m, "?")
	if m.helpTopic() != "Host" || !strings.Contains(fmt.Sprint(m.helpRows()), "Change Nothing") {
		t.Fatal("control page shows preference help")
	}
	// An in-flight response for an old scope cannot change the current controls.
	m.controlAll = true
	old := m.control
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: helperipc.OpControlStatus}}, resp: &helperipc.Response{Control: &helperipc.ControlStatus{}}})
	if m.control != old {
		t.Fatal("stale scope replaced current status")
	}
	m.mode = modeSettings
	if g, s := m.place(); g != screenHost || screenSections[g][s].name != "Controls" {
		t.Fatal("lost the Controls screen")
	}
}

func TestControlSettingsActionsDescribeIndependentHolds(t *testing.T) {
	m := testModel()
	m.gotoKey('!')
	m.w, m.h = 100, 24
	m.control = &helperipc.ControlStatus{Durable: true, VMs: true, TrafficBlocked: true,
		VM: []helperipc.ControlVM{{Name: "one", State: helperipc.StatePaused, GPU: true}, {Name: "two", State: helperipc.StatePaused, GPU: true}}}
	out := plainScreen(m)
	for _, want := range []string{"Add Network Block", "Resume VMs", "2/2 paused", "Resume does not end a network block"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing independent-hold guidance %q:\n%s", want, out)
		}
	}
	if strings.Count(out, "GPU work") != 1 {
		t.Fatal("GPU guidance duplicated for each VM")
	}
	m.control.Network = true
	if !strings.Contains(plainScreen(m), "Restore Networking") {
		t.Fatal("personal network block has no release action")
	}
	m.readOnly = true
	out = plainScreen(m)
	if !strings.Contains(out, "View Only") || strings.Contains(out, "Enter Review") || strings.Contains(out, "Restore Networking") {
		t.Fatal("read-only controls advertise a workload change")
	}
}

func TestControlDoesNotPersistInPresentationSettings(t *testing.T) {
	m := testModel()
	m.controlAll = true
	m.control = &helperipc.ControlStatus{Network: true, VMs: true}
	path := filepath.Join(t.TempDir(), "dashboard.json")
	if err := saveDashSettings(path, m.set); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "control") || strings.Contains(string(b), "network") {
		t.Fatal("persisted host controls in user preferences")
	}
}

func TestControlPartialResumeOffersConfirmedRepause(t *testing.T) {
	m := testModel()
	m.gotoKey('!')
	m.controlSel = 2
	m.control = &helperipc.ControlStatus{Durable: true, VMs: true, Releasing: true, TrafficBlocked: true}
	press(m, "\r")
	if m.mode != modeMenu {
		t.Fatal("no recovery choices")
	}
	press(m, "\x1b[B")
	press(m, "\r")
	if m.mode != modeConfirm || m.confirm.Req.ControlAction != helperipc.ControlVMsPause {
		t.Fatal("re-pause skipped its confirmation")
	}
}

// N blocks the network of the boot on screen, asks first, and then offers the
// end of the block. The block of all VMs is not the one that N ends.
func TestNetworkBlockOfOneVM(t *testing.T) {
	m := testModel()
	m.vms[0].Instance = "ABC"
	press(m, "N")
	if m.mode != modeConfirm || !strings.Contains(m.prompt, "Block the network of web until it is restored or the VM stops?") {
		t.Fatalf("mode %v prompt %q", m.mode, m.prompt)
	}
	a := press(m, "y")
	if a == nil || a.Req.Op != helperipc.OpControl || a.Req.ControlAction != helperipc.ControlNetworkBlock || a.Req.Name != "web" || a.Req.ExpectedInstance != "ABC" || a.Req.All {
		t.Fatalf("request %+v", a)
	}
	m.result(dashResult{act: *a, resp: &helperipc.Response{Control: &helperipc.ControlStatus{}}})
	if m.busy != "" || m.statusE || !strings.Contains(m.status, "Blocked the network of web") {
		t.Errorf("busy %q status %q", m.busy, m.status)
	}
	m.vms[0].NetworkBlocks = []string{helperipc.NetworkBlockUser}
	press(m, "N")
	if !strings.Contains(m.prompt, "Block the network of web") {
		t.Errorf("with another block: %q", m.prompt)
	}
	press(m, "n")
	m.vms[0].NetworkBlocks = []string{helperipc.NetworkBlockUser, helperipc.NetworkBlockVM}
	press(m, "a")
	if out := plainScreen(m); !strings.Contains(out, "Restore Network") || strings.Contains(out, "Block Network") {
		t.Errorf("menu:\n%s", out)
	}
	press(m, "\x1b")
	press(m, "N")
	if a = press(m, "y"); a == nil || a.Req.ControlAction != helperipc.ControlNetworkRestore {
		t.Fatalf("request %+v", a)
	}
	m.result(dashResult{act: *a, resp: &helperipc.Response{Error: "root blocked the network of web. Only root can restore it"}})
	if !m.statusE || !strings.Contains(m.status, "Only root can restore it") {
		t.Errorf("status %q", m.status)
	}
	m.mode = modeList
	if out := plainScreen(m); !strings.Contains(out, "Network Blocked") && !strings.Contains(out, "Network:Blocked") {
		t.Errorf("the list does not show the block:\n%s", out)
	}
}
