package cli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/policy"
)

func TestPresetPolicies(t *testing.T) {
	p, err := app.PresetPolicy("a", "none", nil, nil, 2, 1024, 0)
	if err != nil || len(p.Network.Egress) != 0 {
		t.Fatalf("none: %v %+v", err, p)
	}
	p, err = app.PresetPolicy("a", "", nil, nil, 2, 1024, 0)
	if err != nil || len(p.Network.Egress) != 0 {
		t.Fatalf("no preset: %v %+v", err, p)
	}
	p, err = app.PresetPolicy("a", "web-read", nil, []string{"api.example.com:443"}, 2, 1024, 0)
	if err != nil || len(p.Network.Egress) != 2 || p.Network.Egress[0].Access != policy.AccessReadOnly || p.Network.Egress[1].Access != policy.AccessFull {
		t.Fatalf("web-read: %v %+v", err, p)
	}
	p, err = app.PresetPolicy("a", "debian", []string{"pypi.org:443"}, nil, 2, 1024, 0)
	if err != nil || len(p.Network.Egress) != 3 || p.Network.Egress[1].Host != "snapshot.debian.org" || p.Network.Egress[1].Access != policy.AccessReadOnly || p.Network.Egress[2].Host != "pypi.org" || p.Network.Egress[2].Access != policy.AccessReadOnly {
		t.Fatalf("debian: %v %+v", err, p)
	}
	p, err = app.PresetPolicy("a", "", nil, []string{"pypi.org:443", "pypi.org:443", "93.184.216.0/24:443"}, 2, 1024, 0)
	if err != nil || len(p.Network.Egress) != 2 || p.Network.Egress[0].Host != "pypi.org" || p.Network.Egress[0].Access != policy.AccessFull || p.Network.Egress[1].CIDR == "" {
		t.Fatalf("full rules: %v %+v", err, p)
	}
	// Refused: rules with none, a typo, a read-only range, read-only access
	// to every host without the preset, and the same host with both levels.
	for _, c := range []struct {
		preset     string
		read, full []string
	}{
		{"none", nil, []string{"a.example.com:443"}},
		{"open", nil, nil},
		{"allowlist", nil, []string{"pypi.org:443"}},
		{"", nil, []string{"nonsense"}},
		{"", []string{"93.184.216.0/24:443"}, nil},
		{"", []string{"*:443"}, nil},
		{"web-read", nil, []string{"*:443"}},
		{"", []string{"pypi.org:443"}, []string{"pypi.org:80,443"}},
	} {
		if _, err := app.PresetPolicy("a", c.preset, c.read, c.full, 2, 1024, 0); err == nil {
			t.Errorf("%q %v %v accepted", c.preset, c.read, c.full)
		}
	}
	if _, err := app.PresetPolicy("Bad Name", "none", nil, nil, 2, 1024, 0); err == nil {
		t.Error("bad name accepted")
	}
}

func TestPolicyNewWritesFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "x.json")
	var out, errb bytes.Buffer
	if rc := policyNewCmd([]string{"x", "-allow-full", "pypi.org:443", "-o", file}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
	if _, err := policy.Load(file); err != nil {
		t.Fatal(err)
	}
	// Never overwrites.
	if rc := policyNewCmd([]string{"x", "-o", file}, &out, &errb); rc == 0 {
		t.Fatal("overwrote an existing file")
	}
	if rc := policyNewCmd(nil, &out, &errb); rc != 2 {
		t.Fatalf("no name: rc %d", rc)
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errb.String(), "already exists") {
		t.Errorf("overwrite refusal does not say why: %s", errb.String())
	}
}

// policy new -o makes the folder the file goes in, as the docs' first
// policy example (~/.config/scuro/policies/NAME.json) needs on a new account.
func TestPolicyNewMakesTheFolder(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config", "scuro", "policies", "web.json")
	var out, errb bytes.Buffer
	if rc := policyNewCmd([]string{"web", "-network", "debian", "-o", file}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
	p, err := policy.Load(file)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Network.Egress) == 0 {
		t.Error("debian preset wrote no software sources")
	}
}

func TestShowPolicy(t *testing.T) {
	p, err := policy.Parse([]byte(`{"version":1,"name":"demo","image":{"min_tier":"native"},
	  "resources":{"vcpus":2,"memory_mib":512,"scratch_mib":64,"scratch_encryption":"off_insecure"},
	  "gpu":{"mode":"none"},
	  "network":{"egress":[{"host":"*","ports":[80,443],"access":"read_only"},{"host":"api.example.com","ports":[443],"access":"full"}],
	  "routes":[{"to":"db","port":5432}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	got := ShowPolicy(p)
	for _, want := range []string{"demo", "Image Rule  Signed image required", "Image Pins  None (any image that meets the rule)",
		"vCPUs       2", "Memory      512 MiB", "Scratch     64 MiB",
		"Internet    Read only, ports 80, 443: any public site", "Full access, port 443: api.example.com",
		"db, port 5432", "Turned Off", "Scratch"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	p.Network = policy.Network{}
	p.Resources.ScratchEncryption = ""
	got = ShowPolicy(p)
	if !strings.Contains(got, "Internet    None") || strings.Contains(got, "Turned Off") {
		t.Errorf("closed policy:\n%s", got)
	}
}

func TestShowPolicyLimits(t *testing.T) {
	p, err := policy.Parse([]byte(`{"version":1,"name":"demo","image":{"min_tier":"native"},
	  "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},
	  "network":{"egress":[{"host":"api.example.com","ports":[443],"access":"full"}],
	  "bandwidth":{"up_mbit":10,"down_mbit":100},
	  "byte_budget":{"upload_mib":500,"download_mib":2048,"period":"day","per_destination":true}}}`))
	if err != nil {
		t.Fatal(err)
	}
	got := ShowPolicy(p)
	for _, want := range []string{"Speed: up to 10 Mbit/s out, 100 Mbit/s in", "Data: 500 MiB out, 2 GiB in per day, for each destination"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	p.Network.Bandwidth, p.Network.ByteBudget = nil, nil
	if got := ShowPolicy(p); !strings.Contains(got, "Limits      Connections: default limit") {
		t.Errorf("no limits:\n%s", got)
	}
}

func TestShowPolicyInternal(t *testing.T) {
	p := &policy.Policy{Name: "x", Image: policy.Image{MinTier: policy.TierNative}, Resources: policy.Resources{VCPUs: 1, MemoryMiB: 64}, GPU: policy.GPU{Mode: policy.GPUNone},
		Network: policy.Network{Egress: []policy.EgressRule{{CIDR: "10.1.2.0/24", Ports: []int{8080}, Internal: true}}}}
	if got := ShowPolicy(p); !strings.Contains(got, "Full access, port 8080: 10.1.2.0/24 (private network)") {
		t.Errorf("got:\n%s", got)
	}
}

func TestHostExecIsDescribedWithItsRootCase(t *testing.T) {
	p, err := policy.Parse([]byte(`{"version":1,"name":"demo","image":{"min_tier":"native"},
	  "resources":{"vcpus":1,"memory_mib":256},"gpu":{"mode":"none"},"network":{"host_exec":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := ShowPolicy(p); !strings.Contains(got, "as root in a machine whose root is its vault") {
		t.Errorf("host_exec shown without the root case:\n%s", got)
	}
}

// A policy with missing fields gets one Error line and one row for each missing field.
func TestPolicyCheckNamesMissingFields(t *testing.T) {
	file := filepath.Join(t.TempDir(), "p.json")
	if err := os.WriteFile(file, []byte(`{"version":1,"name":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if rc := policyCmd([]string{"check", file}, &out, &errb); rc != 1 {
		t.Fatalf("rc=%d", rc)
	}
	text := errb.String()
	if strings.Count(text, "Error:") != 1 || strings.Count(text, "Hint:") != 1 {
		t.Errorf("want one Error and one Hint:\n%s", text)
	}
	for _, want := range []string{"image.min_tier", "resources.vcpus", "resources.memory_mib", "gpu.mode", "Is required"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	if strings.Contains(text, `""`) || strings.Contains(text, "is outside 1-64") {
		t.Errorf("a missing field is still reported as a wrong value:\n%s", text)
	}
}

// Two policies that differ only in what they require must not read the same:
// a required protection blocks the start on a host that cannot give it.
func TestShowPolicyNamesRequiredProtections(t *testing.T) {
	base := `{"version":1,"name":"demo","image":{"min_tier":"native"},
	  "resources":{"vcpus":1,"memory_mib":256},"gpu":{"mode":"none"},"network":{}%s}`
	plain, err := policy.Parse([]byte(fmt.Sprintf(base, "")))
	if err != nil {
		t.Fatal(err)
	}
	strict, err := policy.Parse([]byte(fmt.Sprintf(base, `,"boot":{"tpm":"required"}`)))
	if err != nil {
		t.Fatal(err)
	}
	a, b := ShowPolicy(plain), ShowPolicy(strict)
	if a == b {
		t.Fatalf("boot.tpm required is not shown:\n%s", b)
	}
	if strings.Contains(a, "Required") || !strings.Contains(b, "Required    TPM") {
		t.Errorf("default:\n%s\nrequired:\n%s", a, b)
	}
}

func TestShowPolicyLocalPortsAndBoot(t *testing.T) {
	p, err := policy.Parse([]byte(`{"version":1,"name":"demo","image":{"min_tier":"native"},
	  "resources":{"vcpus":1,"memory_mib":256},"boot":{"kernel":"cpu"},"gpu":{"mode":"none"},
	  "network":{"host_services":[{"port":8080}],"local_ports":[{"local":9000,"to":"host","port":8080}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	got := ShowPolicy(p)
	for _, want := range []string{"Boot        CPU kernel", "Local       127.0.0.1:9000 in the VM leads to host.scuro, port 8080"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

// Two policies that differ only in an image pin read differently, and a
// secret row names who holds the real value.
func TestShowPolicyPinsAndSecretReceivers(t *testing.T) {
	base := `{"version":1,"name":"demo","image":{"min_tier":"native"%s},
	  "resources":{"vcpus":1,"memory_mib":256},"gpu":{"mode":"none"},
	  "network":{"egress":[{"host":"api.example.com","ports":[443],"access":"full"}],"secrets":[
	    {"name":"api-key","env":"API_KEY","hosts":["api.example.com"],"header":"Authorization"},
	    {"name":"llm-token","env":"LLAMA_API_KEY","verify":true}]}}`
	open, err := policy.Parse([]byte(fmt.Sprintf(base, "")))
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := policy.Parse([]byte(fmt.Sprintf(base, `,"digests":["sha256:`+strings.Repeat("0f", 32)+`"]`)))
	if err != nil {
		t.Fatal(err)
	}
	a, b := ShowPolicy(open), ShowPolicy(pinned)
	if !strings.Contains(a, "Image Pins  None (any image that meets the rule)") || !strings.Contains(b, "Image Pins  sha256:0f0f0f0f0f0f0f0f...") {
		t.Errorf("pins not shown:\n%s\n%s", a, b)
	}
	for _, want := range []string{"api-key: placeholder in API_KEY, real value sent only to api.example.com", "llm-token: real value in LLAMA_API_KEY"} {
		if !strings.Contains(a, want) {
			t.Errorf("missing %q in:\n%s", want, a)
		}
	}
}

func TestPolicyNewNamedReadAndVMNames(t *testing.T) {
	p, err := app.PresetPolicy("fetch", "", []string{"packages.example.org:443"}, nil, 2, 1024, 0)
	if err != nil || len(p.Network.Egress) != 1 || p.Network.Egress[0].Access != policy.AccessReadOnly {
		t.Fatalf("named-read: %+v %v", p, err)
	}
	if _, err := app.ChoicePolicy("fetch", "named-read", nil, 2, 1024, 0); err == nil {
		t.Error("named hosts without hosts accepted")
	}
	_, err = app.PresetPolicy("web", "", nil, []string{"db:5432"}, 2, 1024, 0)
	msg, hint := errHint(err)
	if msg != "db:5432 does not name an Internet host" || !strings.Contains(hint, `{"to": "db", "port": 5432} to network.routes`) {
		t.Errorf("VM name as a host: %q %q", msg, hint)
	}
	var out, errOut bytes.Buffer
	if code := policyNewCmd([]string{"-allow-full", "db:5432", "web"}, &out, &errOut); code != 1 ||
		strings.Count(errOut.String(), "Hint:") != 1 || !strings.Contains(errOut.String(), "network.listen") {
		t.Errorf("policy new with a VM name: %d %q", code, errOut.String())
	}
}

// Full access to any public site: the preset, and -allow-full for more ports.
func TestPresetPolicyFullInternet(t *testing.T) {
	p, err := app.PresetPolicy("a", "web-full", nil, []string{"*:8443", "api.example.com:9000", "*:8443"}, 2, 1024, 0)
	if err != nil || !p.Network.FullInternet() || len(p.Network.Egress) != 3 || !slices.Equal(p.Network.Egress[0].Ports, []int{22, 80, 443}) {
		t.Fatalf("%v %+v", err, p)
	}
	show := ShowPolicy(p)
	for _, want := range []string{
		"Internet    Full Internet. This VM can send data to any site\n",
		"              Full access, ports 22, 80, 443: any public site\n",
		"              Full access, port 9000: api.example.com\n",
	} {
		if !strings.Contains(show, want) {
			t.Errorf("no %q in\n%s", want, show)
		}
	}
	// Read-only web access with one more port is still named what it is.
	p, err = app.PresetPolicy("a", "web-read", nil, []string{"*:22"}, 2, 1024, 0)
	if err != nil || !p.Network.FullInternet() {
		t.Errorf("web-read with full access on port 22: %v %+v", err, p)
	}
	// No other preset and no supplied policy gives it.
	for _, preset := range []string{"none", "web-read", "debian"} {
		if p, err := app.PresetPolicy("a", preset, nil, nil, 2, 1024, 0); err != nil || p.Network.FullInternet() {
			t.Errorf("%s: %v %+v", preset, err, p)
		}
	}
	files, err := filepath.Glob("../../images/*/policy*.json")
	if err != nil || len(files) == 0 {
		t.Fatal("no supplied policies", err)
	}
	for _, f := range files {
		if p, err := policy.Load(f); err != nil || p.Network.FullInternet() {
			t.Errorf("%s: %v, full Internet", f, err)
		}
	}
}

// -allow with the host, the policy's own name or every host: each gets its
// own explanation, and nothing is written.
func TestPolicyNewRefusesHostSelfAndEveryHost(t *testing.T) {
	cases := []struct {
		preset, allow, msg, hint string
	}{
		{"full", "host:9090", "host:9090 does not name an Internet host", "network.host_services"},
		{"full", "observer:9090", "observer:9090 does not name an Internet host", "The VM observer reaches its own services at 127.0.0.1"},
		{"read", "*:443", "*:443 names every host, not a named host", "-network web-read"},
	}
	for _, c := range cases {
		read, full := []string{c.allow}, []string(nil)
		if c.preset == "full" {
			read, full = nil, read
		}
		_, err := app.PresetPolicy("observer", "", read, full, 2, 1024, 0)
		msg, hint := errHint(err)
		if msg != c.msg || !strings.Contains(hint, c.hint) || strings.Contains(hint, "network.routes") {
			t.Errorf("%s %s: %q %q", c.preset, c.allow, msg, hint)
		}
	}
	if _, err := app.PresetPolicy("fetch", "", []string{"*.example.org:443"}, nil, 2, 1024, 0); err != nil {
		t.Errorf("a named wildcard domain: %v", err)
	}
}
