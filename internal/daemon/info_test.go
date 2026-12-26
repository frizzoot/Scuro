package daemon

import (
	"strings"
	"testing"
	"time"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/router"
)

const infoPolicy = `{"version":1,"name":"web","image":{"min_tier":"native"},
"resources":{"vcpus":2,"memory_mib":1024,"scratch_mib":512,"scratch_encryption":"off_insecure","vault_mib":64},
"gpu":{"mode":"none"},
"network":{"egress":[{"host":"api.example.com","ports":[443],"access":"read_only"},{"host":"x.example.org","ports":[80,443],"access":"full"}],
"routes":[{"to":"db","port":5432}],"listen":[{"port":8080,"from":["host"]}]},
"boot":{"tpm":"required"}}`

func TestDescribe(t *testing.T) {
	p, err := policy.Parse([]byte(infoPolicy))
	if err != nil {
		t.Fatal(err)
	}
	d := describe(p, true)
	if d.VCPUs != 2 || d.MemoryMiB != 1024 || d.Tier != "native" || !d.Live {
		t.Fatalf("resources wrong: %+v", d)
	}
	if d.ScratchEnc != "off" || d.BootTPM != "required" || d.EndToEnd != "default" || d.SecureChannel != "default" {
		t.Fatalf("settings wrong: %+v", d)
	}
	if got := strings.Join(d.Egress, "|"); got != "api.example.com:443 (read-only)|x.example.org:80,443" {
		t.Fatalf("egress %q", got)
	}
	if d.Routes[0] != "db:5432" || d.Listen[0] != "8080 <- host" {
		t.Fatalf("routes/listen: %+v %+v", d.Routes, d.Listen)
	}
	if d.InspectRPM != policy.DefaultInspectRPM {
		t.Fatalf("inspect rpm %d", d.InspectRPM)
	}
	if d.ConnRate != "20/s burst 40" {
		t.Fatalf("rate %q", d.ConnRate)
	}
	if d.PolicyHash != p.Hash() || !strings.HasPrefix(d.PolicyHash, "sha256:") {
		t.Fatalf("policy hash %q", d.PolicyHash)
	}
}

func TestInfoUnknownAndSaved(t *testing.T) {
	d, _ := newLife(t)
	if r := d.info("nope"); r.Error == "" {
		t.Fatal("unknown VM must be an error")
	}
	if err := d.saved().Put(SavedVM{Name: "web", Image: "base", Policy: infoPolicy}); err != nil {
		t.Skipf("cannot save in this setup: %v", err)
	}
	r := d.info("web")
	if r.Error != "" || r.Info == nil || r.Info.Live || r.Info.VCPUs != 2 {
		t.Fatalf("saved info: %+v", r)
	}
	_ = helperipc.OpInfo
}

func TestAddLiveBudgetAndDenials(t *testing.T) {
	p, err := policy.Parse([]byte(strings.Replace(infoPolicy, `"network":{`, `"network":{"byte_budget":{"upload_mib":100,"download_mib":500},`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	v := &router.VM{Name: "web", Policy: p}
	d := describe(p, true)
	addLive(d, v)
	if got := strings.Join(d.Budget, "|"); got != "Upload 0 of 100 MiB|Download 0 of 500 MiB" {
		t.Fatalf("budget %q", got)
	}
	if d.BudgetState != "ok" || d.BudgetResets != "VM start" || len(d.Denied) != 0 {
		t.Fatalf("%+v", d)
	}
}

func TestExecReadinessAndSavedPolicy(t *testing.T) {
	d, _ := newLife(t)
	p, err := policy.Parse([]byte(infoPolicy))
	if err != nil {
		t.Fatal(err)
	}
	p.Network.HostExec = true
	d.VMs.Add(&router.VM{Name: "web", CID: 5, Instance: "boot", Policy: p, Owner: 1000})
	if err := d.saved().Put(SavedVM{Name: "web", Image: "base", Policy: infoPolicy, Owner: 1000}); err != nil {
		t.Fatal(err)
	}
	info := d.info("web").Info
	if info.SavedPolicyHash == "" || info.SavedPolicyHash == info.PolicyHash || len(info.SavedChanges) == 0 {
		t.Fatalf("no policy drift: %+v", info)
	}
	yes, no := true, false
	for value, want := range map[*bool]string{nil: "unknown", &no: "pending", &yes: "ready"} {
		rows := []helperipc.VMInfo{{Name: "web", CID: 5, Instance: "boot"}}
		d.Stats = func(string) (*helperipc.VMStats, error) { return &helperipc.VMStats{ExecReady: value}, nil }
		d.VMs.annotate(rows, false)
		d.addHealth(rows, time.Now())
		if rows[0].Health != "ok" || rows[0].ExecState != want {
			t.Fatalf("want %s got %+v", want, rows)
		}
	}
	next := *p
	next.Resources.MemoryMiB *= 2
	next.Resources.VaultMiB *= 2
	if vaultChangeHint(p, &next) != "" {
		t.Fatal("growth needs no reseal")
	}
	next.Resources.ScratchMiB = 0
	if !strings.Contains(vaultChangeHint(p, &next), "vault upgrade web") {
		t.Fatal("missing measured change warning")
	}
}
