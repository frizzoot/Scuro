package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func refreshFixture(t *testing.T) (settings, rules, resolv, peers string) {
	t.Helper()
	d := t.TempDir()
	settings = filepath.Join(d, "firewall.json")
	rules = filepath.Join(d, "firewall.nft")
	resolv = filepath.Join(d, "resolv.conf")
	peers = filepath.Join(d, "peers")
	os.MkdirAll(peers, 0o755)
	os.WriteFile(settings, []byte(`{"router_uid":982,"vm_uid_first":64000,"vm_uid_last":64015}`), 0o644)
	os.WriteFile(resolv, []byte("nameserver 127.0.0.53\n"), 0o644)
	return
}

func TestFirewallRefreshOpensPairedHostAndReconcilesUnchangedRules(t *testing.T) {
	settings, rules, resolv, peers := refreshFixture(t)
	os.WriteFile(filepath.Join(peers, "peers.json"), []byte(`{"version":2,"peers":[{"name":"lab","address":"ssh://agent@10.99.99.21","fingerprint":"`+strings.Repeat("ab", 32)+`","paired_at":"2026-11-15T00:00:00Z"}]}`), 0o644)
	var cmds []string
	run := func(argv ...string) error { cmds = append(cmds, strings.Join(argv, " ")); return nil }
	var out, errb bytes.Buffer
	if rc := firewallRefresh(settings, rules, resolv, peers, "nft", run, &out, &errb); rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
	b, err := os.ReadFile(rules)
	if err != nil || !strings.Contains(string(b), "elements = { 10.99.99.21 . 22 }") {
		t.Fatalf("rules: %v\n%s", err, b)
	}
	if len(cmds) != 2 || !strings.HasPrefix(cmds[0], "nft -c -f ") || !strings.HasPrefix(cmds[1], "nft -f ") {
		t.Fatalf("commands: %v", cmds)
	}
	cmds = nil
	out.Reset()
	if rc := firewallRefresh(settings, rules, resolv, peers, "nft", run, &out, &errb); rc != 0 || len(cmds) != 2 {
		t.Fatalf("second run: rc %d, commands %v", rc, cmds)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(settings), "peers.disabled"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if rc := firewallRefresh(settings, rules, resolv, peers, "nft", run, &out, &errb); rc != 0 {
		t.Fatalf("disabled refresh: rc %d: %s", rc, &errb)
	}
	if b, err := os.ReadFile(rules); err != nil || strings.Contains(string(b), "10.99.99.21") {
		t.Fatalf("refresh restored a disabled peer endpoint: %v\n%s", err, b)
	}
}

func TestFirewallRefreshKeepsOldRulesWhenNftRefuses(t *testing.T) {
	settings, rules, resolv, peers := refreshFixture(t)
	os.WriteFile(rules, []byte("old rules\n"), 0o644)
	os.WriteFile(filepath.Join(peers, "peers.json"), []byte(`{"version":2,"peers":[{"name":"lab","address":"ssh://agent@10.99.99.21","fingerprint":"`+strings.Repeat("ab", 32)+`","paired_at":"2026-11-15T00:00:00Z"}]}`), 0o644)
	run := func(argv ...string) error { return os.ErrInvalid }
	var out, errb bytes.Buffer
	if rc := firewallRefresh(settings, rules, resolv, peers, "nft", run, &out, &errb); rc == 0 {
		t.Fatal("succeeded although nft refused the rules")
	}
	if b, _ := os.ReadFile(rules); string(b) != "old rules\n" {
		t.Fatalf("live rules changed: %q", b)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(rules), ".firewall-*")); len(left) != 0 {
		t.Fatalf("temp file left behind: %v", left)
	}
}

func TestFirewallRefreshNeedsRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	var out, errb bytes.Buffer
	if rc := firewallRefreshCmd(nil, &out, &errb); rc == 0 || !strings.Contains(errb.String(), "root") {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
}

func TestFirewallRefreshRetriesFailedLoad(t *testing.T) {
	settings, rules, resolv, peers := refreshFixture(t)
	os.WriteFile(rules, []byte("old rules\n"), 0o644)
	calls := 0
	run := func(argv ...string) error {
		calls++
		if calls == 2 {
			return os.ErrPermission
		}
		return nil
	}
	var out, errb bytes.Buffer
	if rc := firewallRefresh(settings, rules, resolv, peers, "nft", run, &out, &errb); rc == 0 {
		t.Fatal("load failure hidden")
	}
	if b, _ := os.ReadFile(rules); string(b) != "old rules\n" {
		t.Fatal("published failed load")
	}
	if rc := firewallRefresh(settings, rules, resolv, peers, "nft", run, &out, &errb); rc != 0 || calls != 4 {
		t.Fatalf("load not retried: %d calls, %s", calls, errb.String())
	}
}
