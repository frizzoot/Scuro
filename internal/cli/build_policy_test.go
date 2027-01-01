package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/imagebuild"
	"scuro/internal/policy"
)

func TestMakePolicyRoundTrips(t *testing.T) {
	a := policyAnswers{active: true, VCPUs: 4, Memory: 8192, Scratch: 1024,
		GPU:    []string{"0000:01:00.0", "0000:01:00.1"},
		Read:   []string{"*.pypi.org:443,80"},
		Full:   []string{"api.example.com:443", "93.184.216.0/24:443"},
		Routes: []string{"gpu-llm-server:8080"}, Listen: []string{"22:host,pi-box"}, Volumes: []string{"lfm3-omni-2b"}}
	p, err := makePolicy("demo", a)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := app.MarshalPolicy(p)
	if _, err := policy.Parse(data); err != nil {
		t.Fatalf("written file does not pass policy check: %v\n%s", err, data)
	}
	if e := p.Network.Egress; p.Volumes[0].Mount != "/models" || e[2].CIDR == "" || e[0].Ports[1] != 80 || e[0].Access != policy.AccessReadOnly || e[1].Access != policy.AccessFull {
		t.Errorf("%+v", p)
	}
	// And back into answers.
	b := answersFromPolicy(p)
	if strings.Join(b.Read, " ") != strings.Join(a.Read, " ") || strings.Join(b.Full, " ") != strings.Join(a.Full, " ") || b.Listen[0] != "22:host,pi-box" {
		t.Errorf("%+v", b)
	}
}

// The questions of scuro build keep full Internet, and only when it is asked
// for.
func TestMakePolicyFullInternet(t *testing.T) {
	p, err := makePolicy("demo", policyAnswers{VCPUs: 1, Memory: 256, Full: []string{"*:22,443"}})
	if err != nil || !p.Network.FullInternet() {
		t.Fatalf("%v %+v", err, p)
	}
	again, err := makePolicy("demo", answersFromPolicy(p))
	if err != nil || !again.Network.FullInternet() || len(again.Network.Egress) != 1 {
		t.Errorf("%v %+v", err, again)
	}
	p, err = makePolicy("demo", policyAnswers{VCPUs: 1, Memory: 256, Read: []string{"*:443"}, Full: []string{"*.example.com:443"}})
	if err != nil || p.Network.FullInternet() {
		t.Errorf("read-only access to any site with full access to one domain: %v %+v", err, p)
	}
}

func TestMakePolicyRejects(t *testing.T) {
	for name, a := range map[string]policyAnswers{
		"private cidr":   {VCPUs: 1, Memory: 256, Full: []string{"10.0.0.0/8:443"}},
		"bad egress":     {VCPUs: 1, Memory: 256, Full: []string{"nohost"}},
		"read-only cidr": {VCPUs: 1, Memory: 256, Read: []string{"93.184.216.0/24:443"}},
		"full to top":    {VCPUs: 1, Memory: 256, Full: []string{"*.com:443"}},
		"gpu low mem":    {VCPUs: 1, Memory: 256, GPU: []string{"0000:01:00.0"}},
		"zero cpus":      {Memory: 256},
		"bad route":      {VCPUs: 1, Memory: 256, Routes: []string{"x"}},
		"self listener":  {VCPUs: 1, Memory: 256, Listen: []string{"80:demo"}},
	} {
		if _, err := makePolicy("demo", a); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMakePolicyKeepsCopiedExtras(t *testing.T) {
	base, err := policy.Load("testdata/policies/cpu-agent.json")
	if err != nil {
		t.Fatal(err)
	}
	a := answersFromPolicy(base)
	a.Memory = 512
	p, err := makePolicy("copy-of-it", a)
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "copy-of-it" || p.Resources.ScratchMiB != base.Resources.ScratchMiB || p.Network.ConnectRate == nil || p.Resources.MemoryMiB != 512 {
		t.Errorf("%+v", p)
	}
}

func TestMakePolicyKeepsGPUDriverAndWipeSettings(t *testing.T) {
	base, err := policy.Load("../../images/debian/policy-gpu.json")
	if err != nil {
		t.Fatal(err)
	}
	base.GPU.VRAMWipe = policy.VRAMWipeRequired
	a := answersFromPolicy(base)
	a.GPUCard, a.GPU = "", []string{"0000:02:00.0"}
	p, err := makePolicy("copy-of-it", a)
	if err != nil {
		t.Fatal(err)
	}
	if p.GPU.Driver != base.GPU.Driver || p.GPU.VRAMWipe != base.GPU.VRAMWipe {
		t.Errorf("GPU settings changed: got %+v, template %+v", p.GPU, base.GPU)
	}
}

func TestAskPolicyCreate(t *testing.T) {
	root, kernel := srcTree(t)
	// create new; cores 2nd choice; memory 3rd; scratch 3rd (4096), encrypt
	// (Enter: yes); read-only hosts bad then good; full access none; routes;
	// listen
	in := "1\n2\n3\n3\n\nnohost\napi.example.com:443\n\n\n8080:host\n"
	pr, out := newAsker(in)
	spec := &imagebuild.Spec{Name: "demo", Kernel: kernel}
	a := askPolicy(pr, "demo", spec, root, "", nil, nil, []string{"other"})
	if !a.active || a.VCPUs != 2 || a.Memory != 2048 || a.Scratch != 4096 || a.ScratchEncryption != "" || len(a.Read) != 1 || len(a.Full) != 0 || a.Listen[0] != "8080:host" {
		t.Errorf("%+v", a)
	}
	for _, want := range []string{"what may this VM do", "create a new policy", "skip for now", "HOST:PORT", "Known VMs: other", "Encrypt the scratch disk?", "never leaves the VM's memory"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestAskPolicyCopyAndSkip(t *testing.T) {
	root, kernel := srcTree(t)
	templates := []knownPolicy{{name: "cpu-agent", path: "testdata/policies/cpu-agent.json"}}
	spec := &imagebuild.Spec{Name: "demo", Kernel: kernel}

	pr, out := newAsker("2\nn\n") // copy cpu-agent, change nothing
	a := askPolicy(pr, "demo", spec, root, "", templates, nil, nil)
	if !a.active || a.base == nil || a.Memory != 256 || !strings.Contains(out.String(), "copy the policy cpu-agent") {
		t.Errorf("%+v\n%s", a, out.String())
	}
	pr, _ = newAsker("3\n") // skip is the last choice
	if a := askPolicy(pr, "demo", spec, root, "", templates, nil, nil); a.active {
		t.Error("skip still active")
	}
}

func TestBuildWritesPolicyFromFlags(t *testing.T) {
	root, kernel := srcTree(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SCURO_POLICY_PATH", "")
	var out, errb bytes.Buffer
	rc := buildCmd([]string{"-root", root, "-y", "-dry-run", "-name", "demo", "-kernel", kernel,
		"-memory", "2048", "-allow-full", "api.example.com:443", "-route", "other:80"}, strings.NewReader(""), &out, &errb)
	if rc != 0 {
		t.Fatalf("rc=%d out=%s err=%s", rc, out.String(), errb.String())
	}
	for _, want := range []string{"Policy, written to", "api.example.com:443", "-allow-full api.example.com:443", "-memory 2048"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	// Dry run writes nothing.
	if _, err := os.Stat(filepath.Join(home, ".config/scuro/policies/demo.json")); err == nil {
		t.Error("dry run wrote the policy")
	}
	// A bad policy flag fails before any build.
	errb.Reset()
	rc = buildCmd([]string{"-root", root, "-y", "-dry-run", "-name", "demo", "-kernel", kernel, "-allow-full", "10.0.0.1/8:22"},
		strings.NewReader(""), &out, &errb)
	if rc != 1 {
		t.Errorf("rc=%d err=%s", rc, errb.String())
	}
}

func TestWritePolicyReplacesOnlyOnConsent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "p", "demo.json")
	pol, err := makePolicy("demo", policyAnswers{VCPUs: 1, Memory: 256})
	if err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if err := writePolicy(nil, false, path, pol, &out, &errb); err != nil {
		t.Fatal(err)
	}
	if _, err := policy.Load(path); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, []byte("mine"), 0o644)
	pr, _ := newAsker("n\n")
	writePolicy(pr, true, path, pol, &out, &errb)
	if b, _ := os.ReadFile(path); string(b) != "mine" {
		t.Error("replaced without consent")
	}
}

// Copying a client's policy for the server it calls must not leave a route to
// itself, and a route to itself typed at the prompt is refused at once.
func TestAskPolicySelfRoute(t *testing.T) {
	root, kernel := srcTree(t)
	templates := []knownPolicy{{name: "llm-client", path: "testdata/policies/llm-client.json"}}
	spec := &imagebuild.Spec{Name: "gpu-llm-server", Kernel: kernel}

	pr, out := newAsker("2\nn\n") // copy llm-client, change nothing
	a := askPolicy(pr, "gpu-llm-server", spec, root, "", templates, nil, nil)
	if !a.active || len(a.Routes) != 0 || !strings.Contains(out.String(), "It points to this VM") {
		t.Errorf("%+v\n%s", a, out.String())
	}
	if _, err := makePolicy("gpu-llm-server", a); err != nil {
		t.Error(err)
	}

	// create new; cores; memory; scratch (none); read-only and full hosts
	// none; self route refused, then none; listen
	pr, out = newAsker("1\n\n\n\n\n\ngpu-llm-server:8080\n\n8080:host\n")
	a = askPolicy(pr, "gpu-llm-server", spec, root, "", templates, nil, []string{"gpu-llm-server", "pi-box"})
	if !a.active || len(a.Routes) != 0 || !strings.Contains(out.String(), "cannot call itself") ||
		!strings.Contains(out.String(), "Known VMs: pi-box\n") {
		t.Errorf("%+v\n%s", a, out.String())
	}
}

func TestAskListNoneClears(t *testing.T) {
	pr, out := newAsker("none\n")
	got := askList(pr, "t", "h", "q", []string{"a:1"}, func(string) error { return nil })
	if len(got) != 0 || !strings.Contains(out.String(), "type none to clear") {
		t.Errorf("%v\n%s", got, out.String())
	}
}

// Answering no to encryption writes the labelled opt-out into the policy,
// and the summary and equivalent flags say so.
func TestAskPolicyPlainScratch(t *testing.T) {
	root, kernel := srcTree(t)
	spec := &imagebuild.Spec{Name: "demo", Kernel: kernel}
	pr, out := newAsker("1\n\n\n2\nn\n\n\n\n")
	a := askPolicy(pr, "demo", spec, root, "", nil, nil, nil)
	if a.Scratch != 1024 || a.ScratchEncryption != policy.ScratchEncryptOff || !strings.Contains(out.String(), "The scratch disk is not encrypted") {
		t.Fatalf("%+v\n%s", a, out.String())
	}
	p, err := makePolicy("demo", a)
	if err != nil {
		t.Fatal(err)
	}
	if p.Resources.ScratchEncryption != policy.ScratchEncryptOff || !strings.Contains(describePolicy(p), "1024 MiB, plain") {
		t.Errorf("%+v\n%s", p.Resources, describePolicy(p))
	}
	if !strings.Contains(strings.Join(equivalentPolicyFlags(a), " "), "-insecure-plain-scratch") {
		t.Error("equivalent flags lack the opt-out")
	}
	// Saying yes again clears the opt-out back to the default.
	pr, _ = newAsker("\n\n\ny\n\n\n\n") // keep cores, memory, scratch; encrypt: yes
	a.ScratchEncryption = policy.ScratchEncryptOff
	askPolicyFields(pr, &a, "demo", spec, nil, nil)
	if a.ScratchEncryption != "" {
		t.Errorf("opt-out kept: %+v", a)
	}
}

func TestPolicyTPMFlags(t *testing.T) {
	a := policyAnswers{active: true, VCPUs: 2, Memory: 1024, TPM: policy.TPMOff}
	p, err := makePolicy("demo", a)
	if err != nil {
		t.Fatal(err)
	}
	if p.Boot.TPM != policy.TPMOff || !strings.Contains(describePolicy(p), "TPM           Off") {
		t.Errorf("%+v\n%s", p.Boot, describePolicy(p))
	}
	if !strings.Contains(strings.Join(equivalentPolicyFlags(a), " "), "-insecure-no-tpm") {
		t.Error("equivalent flags lack the opt-out")
	}
	a.TPM = policy.TPMRequired
	if !strings.Contains(strings.Join(equivalentPolicyFlags(a), " "), "-require-tpm") {
		t.Error("equivalent flags lack the requirement")
	}
}

// A policy given with -policy-from keeps each rule's access level and its
// internal range setting.
func TestMakePolicyKeepsRuleFlags(t *testing.T) {
	base, err := policy.Parse([]byte(`{"version":1,"name":"x","image":{"min_tier":"native"},
	  "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},
	  "network":{"egress":[{"host":"*","ports":[80,443],"access":"read_only"},
	  {"cidr":"10.1.2.0/24","ports":[22],"internal":true,"access":"full"},{"host":"api.example.com","ports":[443],"access":"full"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	p, err := makePolicy("y", answersFromPolicy(base))
	if err != nil {
		t.Fatal(err)
	}
	e := p.Network.Egress
	if len(e) != 3 || e[0].Access != policy.AccessReadOnly || !e[1].Internal || e[1].Access != policy.AccessFull || e[2].Internal || e[2].Access != policy.AccessFull {
		t.Fatalf("flags lost: %+v", e)
	}
}

func TestBuildYesAsksNothing(t *testing.T) {
	root, kernel := srcTree(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SCURO_POLICY_PATH", "")
	var out, errb bytes.Buffer
	// No policy yet: a default one is made, with no questions (empty stdin).
	rc := buildCmd([]string{"-root", root, "-y", "-dry-run", "-name", "demo", "-kernel", kernel}, strings.NewReader(""), &out, &errb)
	if rc != 0 || !strings.Contains(out.String(), "Policy, written to") {
		t.Fatalf("rc=%d out=%s err=%s", rc, out.String(), errb.String())
	}
	// An existing policy is kept, not replaced.
	dir := filepath.Join(home, ".config/scuro/policies")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "demo.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	rc = buildCmd([]string{"-root", root, "-y", "-dry-run", "-name", "demo", "-kernel", kernel}, strings.NewReader(""), &out, &errb)
	if rc != 0 || !strings.Contains(out.String(), "Policy: the existing ") || strings.Contains(out.String(), "Policy, written to") {
		t.Fatalf("rc=%d out=%s err=%s", rc, out.String(), errb.String())
	}
}
