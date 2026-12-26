package dashboard

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

// A refresh can occur while a previously correct retry message remains visible.
// Never let that instruction initiate a start or target a replacement.
func TestPremergeRetryLaterRefresh(t *testing.T) {
	for _, changed := range []helperipc.VMInfo{
		{Name: "dev", State: helperipc.StateRunning, Instance: "i8", PID: 777, HostPorts: []int{22}},
		{Name: "dev", State: helperipc.StateStopped, Definition: "d3", HostPorts: []int{22}},
		{Name: "idle", State: helperipc.StateStopped, Definition: "d2", HostPorts: []int{22}},
	} {
		t.Run(changed.Name+"-"+changed.State, func(t *testing.T) {
			m := connectModel()
			m.selectVM("dev")
			a := press(m, "o")
			if a == nil || a.Req.Op != opConnect {
				t.Fatal("expected login")
			}
			list := m.result(dashResult{act: *a, resp: &helperipc.Response{Log: "255"}})
			if list == nil || list.Req.Op != helperipc.OpList {
				t.Fatal("expected refresh")
			}
			m.result(dashResult{act: *list, resp: &helperipc.Response{VMs: m.allVMs}})
			if !strings.Contains(m.status, "Press o to try again") {
				return
			}
			m.result(dashResult{act: *list, resp: &helperipc.Response{VMs: []helperipc.VMInfo{changed}}})
			if strings.Contains(m.status, "Press o to try again") {
				message := m.status
				if next := press(m, "o"); next != nil {
					t.Errorf("stale hint %q dispatched %s %s %q", message, next.Req.Op, next.Req.Name, next.Argv)
				}
			}
		})
	}
}

// The decision to approve a personal template needs to disclose disabled
// protections even when other changes already have their own summary line.
func TestPremergeOverrideDisclosure(t *testing.T) {
	m := reviewDebianTemplate(t, true)
	file := &m.polFiles[0]
	file.Text = bytes.Replace(file.Text, []byte(`"network": {`), []byte(`"network": {"end_to_end":"off_insecure",`), 1)
	p, err := policy.Parse(file.Text)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Network.HostExec || p.Network.EndToEnd != policy.EndToEndOff {
		t.Fatal("invalid test policy")
	}
	file.Pol = p
	if err := os.WriteFile(file.Path, file.Text, 0600); err != nil {
		t.Fatal(err)
	}
	m.nvRefreshAuto()
	if a := press(m, "c"); a != nil || m.mode != modeMenu {
		t.Fatalf("expected approval menu, got %q", m.status)
	}
	summary := strings.Join(m.menu.info, " ")
	if !strings.Contains(summary, "end-to-end") || !strings.Contains(summary, "run commands") {
		t.Errorf("approval must disclose both changes, got %q", summary)
	}
}
