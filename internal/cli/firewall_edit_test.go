package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/firewall"
)

func setupFW(t *testing.T) (dir string, settings, rules, resolv string) {
	dir = t.TempDir()
	settings, rules, resolv = filepath.Join(dir, "firewall.json"), filepath.Join(dir, "firewall.nft"), filepath.Join(dir, "resolv.conf")
	os.WriteFile(resolv, []byte("nameserver 1.1.1.1\n"), 0o644)
	s := firewall.Settings{RouterUID: 982, VMUIDFirst: 64000, VMUIDLast: 64015, HostPorts: []int{8080}}
	os.WriteFile(settings, s.JSON(), 0o644)
	return
}

func TestFirewallEdit(t *testing.T) {
	_, settings, rules, resolv := setupFW(t)
	var ran [][]string
	var nftText string
	run := func(argv ...string) error {
		ran = append(ran, argv)
		if len(argv) > 2 && argv[1] == "-c" {
			b, _ := os.ReadFile(argv[3])
			nftText = string(b)
		}
		return nil
	}
	var out, errb bytes.Buffer
	if rc := firewallEdit("allow-host-port", []string{"8081", "8080"}, settings, rules, resolv, "nft", run, &out, &errb); rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
	if !strings.Contains(nftText, "fib daddr type local tcp dport { 8080, 8081 } accept") {
		t.Errorf("ruleset checked by nft:\n%s", nftText)
	}
	if len(ran) != 2 || ran[1][0] != "nft" || ran[1][1] != "-f" {
		t.Errorf("steps: %v", ran)
	}
	written, err := os.ReadFile(settings)
	if err != nil || !strings.Contains(string(written), "8081") || !strings.Contains(string(written), "8080") {
		t.Errorf("saved settings: %s (%v)", written, err)
	}

}

func TestFirewallEditNoChangeAndErrors(t *testing.T) {
	_, settings, rules, resolv := setupFW(t)
	calls := 0
	run := func(argv ...string) error { calls++; return nil }
	var out, errb bytes.Buffer
	if rc := firewallEdit("allow-host-port", []string{"8080"}, settings, rules, resolv, "nft", run, &out, &errb); rc != 0 || calls != 2 || !strings.Contains(out.String(), "The saved settings did not change") {
		t.Errorf("already open: rc %d %q", rc, out.String())
	}
	for name, args := range map[string][]string{"word": {"web"}, "dns": {"53"}, "zero": {"0"}} {
		out.Reset()
		errb.Reset()
		if rc := firewallEdit("allow-host-port", args, settings, rules, resolv, "nft", run, &out, &errb); rc == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	if rc := firewallEdit("allow-internal", []string{"127.0.0.0/8"}, settings, rules, resolv, "nft", run, &out, &errb); rc == 0 {
		t.Error("opened loopback as a private range")
	}
	if rc := firewallEdit("allow-host-port", nil, settings, rules, resolv, "nft", run, &out, &errb); rc != 2 {
		t.Errorf("no ports: rc %d", rc)
	}
	if rc := firewallEdit("ls", nil, filepath.Join(t.TempDir(), "none.json"), rules, resolv, "nft", run, &out, &errb); rc == 0 {
		t.Error("missing settings accepted")
	}
	out.Reset()
	if rc := firewallEdit("ls", nil, settings, rules, resolv, "nft", run, &out, &errb); rc != 0 || !strings.Contains(out.String(), "8080") {
		t.Errorf("ls: %d %q", rc, out.String())
	}
}

func TestFirewallDeny(t *testing.T) {
	_, settings, rules, resolv := setupFW(t)
	var nftText string
	run := func(argv ...string) error {
		if len(argv) > 2 && argv[1] == "-c" {
			b, _ := os.ReadFile(argv[3])
			nftText = string(b)
		}
		return nil
	}
	var out, errb bytes.Buffer
	if rc := firewallEdit("deny-host-port", []string{"8080"}, settings, rules, resolv, "nft", run, &out, &errb); rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
	if strings.Contains(nftText, "type local tcp dport") {
		t.Errorf("port still open:\n%s", nftText)
	}
}

func TestFirewallRenderKeepsSaved(t *testing.T) {
	dir, settings, _, resolv := setupFW(t)
	outFile := filepath.Join(dir, "new.json")
	var out, errb bytes.Buffer
	rc := firewallCmd([]string{"-router-uid", "982", "-vm-uids", "64000-64015", "-resolv-conf", resolv,
		"-allow-host-ports", "9000", "-saved", settings, "-settings-out", outFile}, &out, &errb)
	if rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
	if !strings.Contains(out.String(), "dport { 8080, 9000 } accept") {
		t.Errorf("a reinstall dropped the saved port:\n%s", out.String())
	}
	s, err := firewall.LoadSettings(outFile)
	if err != nil || len(s.HostPorts) != 2 {
		t.Errorf("%v %+v", err, s)
	}
}

func TestFirewallEditRestoresSettingsAfterFailedApply(t *testing.T) {
	_, settings, rules, resolv := setupFW(t)
	before, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	loads := 0
	run := func(args ...string) error {
		if args[1] == "-f" {
			loads++
			if loads == 1 {
				return os.ErrPermission
			}
		}
		return nil
	}
	var out, errb bytes.Buffer
	if rc := firewallEdit("allow-host-port", []string{"8081"}, settings, rules, resolv, "nft", run, &out, &errb); rc == 0 {
		t.Fatal("failed load reported success")
	}
	written, err := os.ReadFile(settings)
	if err != nil || !bytes.Equal(written, before) || loads != 2 {
		t.Fatalf("settings were not reconciled: %s (%v); loads=%d", written, err, loads)
	}
	if rc := firewallEdit("allow-host-port", []string{"8081"}, settings, rules, resolv, "nft", run, &out, &errb); rc != 0 {
		t.Fatalf("retry: %s", errb.String())
	}
}
