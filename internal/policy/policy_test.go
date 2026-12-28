package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const valid = `{
  "version": 1,
  "name": "demo",
  "image": {"min_tier": "native"},
  "resources": {"vcpus": 2, "memory_mib": 1024},
  "gpu": {"mode": "vfio", "devices": ["0000:01:00.0", "0000:01:00.1"]},
  "network": {
    "egress": [{"host": "api.example.com", "ports": [443], "access": "full"}, {"cidr": "8.8.8.0/24", "ports": [443], "access": "full"}],
    "routes": [{"to": "gpu-service", "port": 8000}]
  }
}`

func TestParseValid(t *testing.T) {
	p, err := Parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if p.Network.Egress[0].Protocol != ProtoTCP {
		t.Errorf("protocol default not applied: %q", p.Network.Egress[0].Protocol)
	}
	if p.Network.ConnectRate == nil || *p.Network.ConnectRate != DefaultConnectRate {
		t.Errorf("connect rate default not applied: %+v", p.Network.ConnectRate)
	}
}

func TestExamplesParse(t *testing.T) {
	files, _ := filepath.Glob("../../images/*/policy*.json")
	if len(files) == 0 {
		t.Fatal("no example policies found")
	}
	for _, f := range files {
		if _, err := Load(f); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

// replace swaps one exact substring of the valid document, failing the test
// if it is not there, so a typo in a case can't silently test nothing.
func replace(t *testing.T, old, new string) string {
	t.Helper()
	if !strings.Contains(valid, old) {
		t.Fatalf("test bug: %q not in base document", old)
	}
	return strings.Replace(valid, old, new, 1)
}

func TestStructuralRejects(t *testing.T) {
	cases := map[string]string{
		"unknown field":    replace(t, `"version": 1,`, `"version": 1, "extra": true,`),
		"duplicate key":    replace(t, `"version": 1,`, `"version": 1, "version": 1,`),
		"duplicate nested": replace(t, `{"vcpus": 2,`, `{"vcpus": 2, "vcpus": 64,`),
		"case-folded key":  replace(t, `"version": 1,`, `"Version": 1,`),
		"kelvin-sign key":  replace(t, `"network"`, `"networ\u212a"`),
		"null value":       replace(t, `"name": "demo"`, `"name": null`),
		"trailing data":    valid + ` {}`,
		"trailing garbage": valid + ` x`,
		"top-level array":  `[` + valid + `]`,
		"empty":            ``,
		"float int":        replace(t, `"vcpus": 2`, `"vcpus": 2.5`),
		"string int":       replace(t, `"vcpus": 2`, `"vcpus": "2"`),
		"invalid utf8":     replace(t, `"demo"`, "\"de\xffmo\""),
		"too deep":         replace(t, `"version": 1,`, `"x": [[[[[[[[[1]]]]]]]]],"version": 1,`),
		"oversize":         replace(t, `"demo"`, `"`+strings.Repeat("a", MaxSize)+`"`),
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(doc)); err == nil {
				t.Errorf("accepted")
			}
		})
	}
}

func TestValidationRejects(t *testing.T) {
	cases := map[string]string{
		"version 2":           replace(t, `"version": 1`, `"version": 2`),
		"bad name":            replace(t, `"name": "demo"`, `"name": "Demo"`),
		"name trailing dash":  replace(t, `"name": "demo"`, `"name": "demo-"`),
		"unknown tier":        replace(t, `"native"`, `"signed"`),
		"oci without digest":  replace(t, `"native"`, `"oci"`),
		"bad digest":          replace(t, `{"min_tier": "native"}`, `{"min_tier": "oci", "digests": ["sha256:abc"]}`),
		"zero vcpus":          replace(t, `"vcpus": 2`, `"vcpus": 0`),
		"tiny memory":         replace(t, `"memory_mib": 1024`, `"memory_mib": 16`),
		"gpu low memory":      replace(t, `"memory_mib": 1024`, `"memory_mib": 256`),
		"low max_pids":        replace(t, `"memory_mib": 1024`, `"memory_mib": 1024, "max_pids": 2`),
		"unenforced max_pids": replace(t, `"memory_mib": 1024`, `"memory_mib": 1024, "max_pids": 256`),
		"gpu mode":            replace(t, `"mode": "vfio"`, `"mode": "shared"`),
		"none with devices":   replace(t, `"mode": "vfio"`, `"mode": "none"`),
		"vfio no devices":     replace(t, `"devices": ["0000:01:00.0", "0000:01:00.1"]`, `"devices": []`),
		"bad vram wipe":       replace(t, `"mode": "vfio"`, `"mode": "vfio", "vram_wipe": "maybe"`),
		"bad kernel":          replace(t, `"name": "demo",`, `"name": "demo", "boot": {"kernel": "amd"},`),
		"driver no kernel":    replace(t, `"mode": "vfio"`, `"mode": "vfio", "driver": "nvidia-595"`),
		"vram wipe no gpu":    replace(t, `"gpu": {"mode": "vfio", "devices": ["0000:01:00.0", "0000:01:00.1"]}`, `"gpu": {"mode": "none", "vram_wipe": "required"}`),
		"bad pci":             replace(t, `"0000:01:00.1"`, `"01:00.1"`),
		"pci fn 8":            replace(t, `"0000:01:00.1"`, `"0000:01:00.8"`),
		"pci uppercase":       replace(t, `"0000:01:00.1"`, `"0000:0A:00.1"`),
		"dup pci":             replace(t, `"0000:01:00.1"`, `"0000:01:00.0"`),
		"host and cidr":       replace(t, `{"host": "api.example.com",`, `{"host": "api.example.com", "cidr": "8.8.8.0/24",`),
		"neither":             replace(t, `{"host": "api.example.com", "ports": [443], "access": "full"}`, `{"ports": [443]}`),
		"ip as host":          replace(t, `"api.example.com"`, `"8.8.8.8"`),
		"ipv6 as host":        replace(t, `"api.example.com"`, `"::1"`),
		"short ipv4 host":     replace(t, `"api.example.com"`, `"127.1"`),
		"hex ipv4 host":       replace(t, `"api.example.com"`, `"0x7f.1"`),
		"single label":        replace(t, `"api.example.com"`, `"intranet"`),
		"localhost":           replace(t, `"api.example.com"`, `"db.localhost"`),
		"dot internal":        replace(t, `"api.example.com"`, `"metadata.google.internal"`),
		"broad wildcard":      replace(t, `"api.example.com"`, `"*.com"`),
		"mid wildcard":        replace(t, `"api.example.com"`, `"api.*.com"`),
		"uppercase host":      replace(t, `"api.example.com"`, `"API.example.com"`),
		"trailing dot":        replace(t, `"api.example.com"`, `"api.example.com."`),
		"private cidr":        replace(t, `"8.8.8.0/24"`, `"10.0.0.0/8"`),
		"default route":       replace(t, `"8.8.8.0/24"`, `"0.0.0.0/0"`),
		"v6 default":          replace(t, `"8.8.8.0/24"`, `"::/0"`),
		"metadata":            replace(t, `"8.8.8.0/24"`, `"169.254.169.254/32"`),
		"mapped private":      replace(t, `"8.8.8.0/24"`, `"::ffff:10.0.0.1/128"`),
		"mapped public":       replace(t, `"8.8.8.0/24"`, `"::ffff:8.8.8.8/128"`),
		"nat64":               replace(t, `"8.8.8.0/24"`, `"64:ff9b::a00:1/128"`),
		"6to4":                replace(t, `"8.8.8.0/24"`, `"2002:a00:1::/48"`),
		"ula":                 replace(t, `"8.8.8.0/24"`, `"fd00:ec2::254/128"`),
		"host bits":           replace(t, `"8.8.8.0/24"`, `"8.8.8.1/24"`),
		"cidr zone":           replace(t, `"8.8.8.0/24"`, `"fe80::1%eth0/128"`),
		"access missing":      replace(t, `"ports": [443], "access": "full"}, {"cidr"`, `"ports": [443]}, {"cidr"`),
		"access empty":        replace(t, `"ports": [443], "access": "full"}, {"cidr"`, `"ports": [443], "access": ""}, {"cidr"`),
		"access null":         replace(t, `"ports": [443], "access": "full"}, {"cidr"`, `"ports": [443], "access": null}, {"cidr"`),
		"access unknown":      replace(t, `"ports": [443], "access": "full"}, {"cidr"`, `"ports": [443], "access": "write"}, {"cidr"`),
		"no ports":            replace(t, `"ports": [443], "access": "full"}, {"cidr"`, `"ports": [], "access": "full"}, {"cidr"`),
		"port 0":              replace(t, `"ports": [443], "access": "full"}, {"cidr"`, `"ports": [0], "access": "full"}, {"cidr"`),
		"port 53":             replace(t, `"ports": [443], "access": "full"}, {"cidr"`, `"ports": [53], "access": "full"}, {"cidr"`),
		"port 853":            replace(t, `"ports": [443], "access": "full"}, {"cidr"`, `"ports": [853], "access": "full"}, {"cidr"`),
		"dup port":            replace(t, `"ports": [443], "access": "full"}, {"cidr"`, `"ports": [443, 443], "access": "full"}, {"cidr"`),
		"udp":                 replace(t, `"ports": [443], "access": "full"}, {"cidr"`, `"ports": [443], "access": "full", "protocol": "udp"}, {"cidr"`),
		"route to self":       replace(t, `"to": "gpu-service"`, `"to": "demo"`),
		"route bad port":      replace(t, `"port": 8000`, `"port": 70000`),
		"dup route":           replace(t, `{"to": "gpu-service", "port": 8000}`, `{"to": "gpu-service", "port": 8000}, {"to": "gpu-service", "port": 8000}`),
		"listen no from":      replace(t, `"routes"`, `"listen": [{"port": 1, "from": []}], "routes"`),
		"listen self":         replace(t, `"routes"`, `"listen": [{"port": 1, "from": ["demo"]}], "routes"`),
		"rate zero":           replace(t, `"routes"`, `"connect_rate": {"per_second": 0, "burst": 0}, "routes"`),
		"burst below rate":    replace(t, `"routes"`, `"connect_rate": {"per_second": 10, "burst": 5}, "routes"`),
		"secure chan typo":    replace(t, `"routes"`, `"secure_channel": "off", "routes"`),
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(doc)); err == nil {
				t.Errorf("accepted")
			}
		})
	}
}

func TestErrorsAreCollected(t *testing.T) {
	doc := replace(t, `"vcpus": 2, "memory_mib": 1024`, `"vcpus": 0, "memory_mib": 1`)
	_, err := Parse([]byte(doc))
	if err == nil {
		t.Fatal("accepted")
	}
	for _, want := range []string{"resources.vcpus", "resources.memory_mib"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %s:\n%v", want, err)
		}
	}
}

func TestTierAtLeast(t *testing.T) {
	if !TierNative.AtLeast(TierOCI) || TierOCI.AtLeast(TierNative) || Tier("x").AtLeast(Tier("x")) {
		t.Error("tier ordering wrong")
	}
}

func TestLoadSizeLimit(t *testing.T) {
	f := filepath.Join(t.TempDir(), "big.json")
	if err := os.WriteFile(f, make([]byte, MaxSize+10), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(f); err == nil {
		t.Error("oversize file accepted")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(valid))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Parse(data)
		if err == nil && Validate(p) != nil {
			t.Error("Parse accepted a policy that Validate rejects")
		}
	})
}

func TestVolumes(t *testing.T) {
	base := func(vols string) string {
		return `{"version":1,"name":"demo","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},"network":{},"volumes":` + vols + `}`
	}
	p, err := Parse([]byte(base(`[{"name":"model","mount":"/models"},{"name":"set","mount":"/data"}]`)))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Volumes) != 2 || p.Volumes[1].Mount != "/data" {
		t.Fatalf("got %+v", p.Volumes)
	}
	for name, vols := range map[string]string{
		"mount elsewhere": `[{"name":"model","mount":"/etc"}]`,
		"traversal":       `[{"name":"model","mount":"/models/../etc"}]`,
		"no mount":        `[{"name":"model"}]`,
		"bad name":        `[{"name":"../x","mount":"/models"}]`,
		"dotted name":     `[{"name":"a.b","mount":"/models"}]`,
		"same mount":      `[{"name":"a","mount":"/models"},{"name":"b","mount":"/models"}]`,
		"same name":       `[{"name":"a","mount":"/models"},{"name":"a","mount":"/data"}]`,
		"unknown field":   `[{"name":"a","mount":"/models","rw":true}]`,
	} {
		if _, err := Parse([]byte(base(vols))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPeerHost(t *testing.T) {
	pol := func(name, network string) string {
		return `{"version":1,"name":"` + name + `","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},"network":` + network + `}`
	}
	if _, err := Parse([]byte(pol("demo", `{"listen":[{"port":8080,"from":["host"]}]}`))); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse([]byte(pol("host", `{}`))); err == nil {
		t.Error("a workload named host accepted")
	}
	if _, err := Parse([]byte(pol("demo", `{"routes":[{"to":"host","port":22}]}`))); err == nil {
		t.Error("a route to the host accepted")
	}
}

func TestSecureChannelValues(t *testing.T) {
	for _, v := range []string{"required", "off_insecure"} {
		p, err := Parse([]byte(replace(t, `"routes"`, `"secure_channel": "`+v+`", "routes"`)))
		if err != nil || p.Network.SecureChannel != v {
			t.Errorf("%s: %v", v, err)
		}
	}
}

func TestEndToEndValues(t *testing.T) {
	for v, on := range map[string]bool{"required": true, "off_insecure": false} {
		p, err := Parse([]byte(replace(t, `"routes"`, `"end_to_end": "`+v+`", "routes"`)))
		if err != nil || p.Network.EndToEnd != v || p.Network.EndToEndOn() != on {
			t.Errorf("%s: %v", v, err)
		}
	}
	if p, err := Parse([]byte(replace(t, `"routes"`, `"routes"`))); err != nil || !p.Network.EndToEndOn() {
		t.Errorf("default is not on: %v", err)
	}
	if _, err := Parse([]byte(replace(t, `"routes"`, `"end_to_end": "off", "routes"`))); err == nil {
		t.Error("unknown end_to_end value accepted")
	}
}

func TestRollbackProtectionValues(t *testing.T) {
	for _, v := range []string{"required", "off_insecure"} {
		p, err := Parse([]byte(replace(t, `{"min_tier": "native"}`, `{"min_tier": "native", "rollback_protection": "`+v+`"}`)))
		if err != nil || p.Image.RollbackProtection != v {
			t.Errorf("%s: %v", v, err)
		}
	}
	if _, err := Parse([]byte(replace(t, `{"min_tier": "native"}`, `{"min_tier": "native", "rollback_protection": "off"}`))); err == nil {
		t.Error("unknown rollback_protection value accepted")
	}
}

func TestScratchEncryptionValues(t *testing.T) {
	res := `"memory_mib": 1024}`
	for _, c := range []struct {
		v               string
		hostOff, wantOn bool
	}{
		{"", false, true}, {"", true, false},
		{"required", false, true}, {"required", true, true},
		{"off_insecure", false, false}, {"off_insecure", true, false},
	} {
		text := replace(t, res, `"memory_mib": 1024, "scratch_mib": 64, "scratch_encryption": "`+c.v+`"}`)
		if c.v == "" {
			text = replace(t, res, `"memory_mib": 1024, "scratch_mib": 64}`)
		}
		p, err := Parse([]byte(text))
		if err != nil || p.Resources.ScratchEncryption != c.v {
			t.Fatalf("%q: %v", c.v, err)
		}
		if got := p.Resources.ScratchEncrypted(c.hostOff); got != c.wantOn {
			t.Errorf("%q host off %v: encrypted=%v, want %v", c.v, c.hostOff, got, c.wantOn)
		}
	}
	if _, err := Parse([]byte(replace(t, res, `"memory_mib": 1024, "scratch_encryption": "off"}`))); err == nil {
		t.Error("unknown scratch_encryption value accepted")
	}
}

func TestVRAMWipeValues(t *testing.T) {
	for _, v := range []string{"required", "off_insecure"} {
		src := replace(t, `"mode": "vfio"`, `"mode": "vfio", "vram_wipe": "`+v+`"`)
		if _, err := Parse([]byte(src)); err != nil {
			t.Errorf("vram_wipe %q rejected: %v", v, err)
		}
	}
}

func TestVaultPolicy(t *testing.T) {
	const res = `"memory_mib": 1024}`
	for name, r := range map[string]string{
		"sealed default": `"memory_mib": 1024, "vault_mib": 64}`,
		"opt out":        `"memory_mib": 1024, "vault_mib": 64, "vault_seal": "off_insecure"}`,
	} {
		if _, err := Parse([]byte(replace(t, res, r))); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, r := range map[string]string{
		"too small":      `"memory_mib": 1024, "vault_mib": 4}`,
		"negative":       `"memory_mib": 1024, "vault_mib": -1}`,
		"seal w/o vault": `"memory_mib": 1024, "vault_seal": "off_insecure"}`,
		"unknown seal":   `"memory_mib": 1024, "vault_mib": 64, "vault_seal": "off"}`,
	} {
		if _, err := Parse([]byte(replace(t, res, r))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The sealed vault needs the vTPM, which needs the secure channel.
	base := func(extra, vault string) string {
		return `{"version": 1, "name": "demo", "image": {"min_tier": "native"},
  "gpu": {"mode": "none"}, "resources": {"vcpus": 1, "memory_mib": 256, "vault_mib": 64` + vault + `}` + extra + `}`
	}
	for name, c := range map[string][2]string{
		"tpm off":     {`, "boot": {"tpm": "off_insecure"}`, ``},
		"channel off": {`, "network": {"secure_channel": "off_insecure"}`, ``},
	} {
		if _, err := Parse([]byte(base(c[0], c[1]))); err == nil {
			t.Errorf("%s: sealed vault accepted", name)
		}
		if _, err := Parse([]byte(base(c[0], `, "vault_seal": "off_insecure"`))); err != nil {
			t.Errorf("%s with vault_seal off: %v", name, err)
		}
	}
}

func TestReadOnlyEgress(t *testing.T) {
	// Base document's egress, with the first rule replaced.
	with := func(rule string) string {
		i := strings.Index(valid, `"egress"`)
		if i < 0 {
			t.Fatal("test bug: no egress in base document")
		}
		j := strings.Index(valid[i:], "}]") + i + 1
		return valid[:i] + `"egress": [` + rule + valid[j:]
	}
	ok := map[string]string{
		"star read_only":   with(`{"host":"*","ports":[80,443],"access":"read_only"}`),
		"named read_only":  with(`{"host":"api.example.com","ports":[443],"access":"read_only"}`),
		"explicit full":    with(`{"host":"api.example.com","ports":[443],"access":"full"}`),
		"cidr full":        with(`{"cidr":"93.184.216.0/24","ports":[443],"access":"full"}`),
		"star full":        with(`{"host":"*","ports":[22,80,443],"access":"full"}`),
		"star with a full": with(`{"host":"*","ports":[443],"access":"read_only"},{"host":"a.example.com","ports":[443],"access":"full"}`),
	}
	for name, doc := range ok {
		if _, err := Parse([]byte(doc)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := map[string]string{
		"star without access": with(`{"host":"*","ports":[443]}`),
		"star without ports":  with(`{"host":"*","access":"full"}`),
		"star with DNS":       with(`{"host":"*","ports":[53],"access":"full"}`),
		"star internal":       with(`{"host":"*","ports":[443],"access":"full","internal":true}`),
		"star over UDP":       with(`{"host":"*","ports":[443],"access":"full","protocol":"udp"}`),
		"cidr read_only":      with(`{"cidr":"93.184.216.0/24","ports":[443],"access":"read_only"}`),
		"unknown access":      with(`{"host":"api.example.com","ports":[443],"access":"write"}`),
		"star and cidr":       with(`{"host":"*","cidr":"93.184.216.0/24","ports":[443],"access":"read_only"}`),
		"mid wildcard":        with(`{"host":"a.*.example.com","ports":[443],"access":"read_only"}`),
		"negative rate":       strings.Replace(valid, `"network": {`, `"network": {"inspect_requests_per_minute": -1,`, 1),
		"rate too high":       strings.Replace(valid, `"network": {`, `"network": {"inspect_requests_per_minute": 6001,`, 1),
	}
	for name, doc := range bad {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSecrets(t *testing.T) {
	with := func(secrets string) string {
		return strings.Replace(valid, `"network": {`, `"network": {"secrets": [`+secrets+`],`, 1)
	}
	const good = `{"name":"gh","env":"GITHUB_TOKEN","hosts":["api.github.com"],"header":"Authorization","format":"Bearer {secret}"}`
	if _, err := Parse([]byte(with(good))); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse([]byte(with(`{"name":"k","env":"API_KEY","hosts":["*.example.com","a.example.org"],"header":"X-Api-Key"}`))); err != nil {
		t.Fatal(err)
	}
	bad := map[string]string{
		"no hosts":       `{"name":"gh","env":"T","hosts":[],"header":"Authorization"}`,
		"star host":      `{"name":"gh","env":"T","hosts":["*"],"header":"Authorization"}`,
		"ip host":        `{"name":"gh","env":"T","hosts":["1.2.3.4"],"header":"Authorization"}`,
		"bad name":       `{"name":"GH","env":"T","hosts":["a.example.com"],"header":"Authorization"}`,
		"bad env":        `{"name":"gh","env":"1T","hosts":["a.example.com"],"header":"Authorization"}`,
		"env path":       `{"name":"gh","env":"PATH","hosts":["a.example.com"],"header":"Authorization"}`,
		"env ld":         `{"name":"gh","env":"LD_PRELOAD","hosts":["a.example.com"],"header":"Authorization"}`,
		"env proxy":      `{"name":"gh","env":"HTTPS_PROXY","hosts":["a.example.com"],"header":"Authorization"}`,
		"header host":    `{"name":"gh","env":"T","hosts":["a.example.com"],"header":"Host"}`,
		"header proxy":   `{"name":"gh","env":"T","hosts":["a.example.com"],"header":"Proxy-Authorization"}`,
		"header newline": `{"name":"gh","env":"T","hosts":["a.example.com"],"header":"X\nY"}`,
		"format no slot": `{"name":"gh","env":"T","hosts":["a.example.com"],"header":"Authorization","format":"Bearer"}`,
		"format two":     `{"name":"gh","env":"T","hosts":["a.example.com"],"header":"Authorization","format":"{secret}{secret}"}`,
		"format control": `{"name":"gh","env":"T","hosts":["a.example.com"],"header":"Authorization","format":"a\u007f{secret}"}`,
		"format unicode": `{"name":"gh","env":"T","hosts":["a.example.com"],"header":"Authorization","format":"\u202e{secret}"}`,
		"format newline": `{"name":"gh","env":"T","hosts":["a.example.com"],"header":"Authorization","format":"a\nb {secret}"}`,
		"duplicate env":  good + `,{"name":"gh2","env":"GITHUB_TOKEN","hosts":["a.example.com"],"header":"X-A"}`,
		"unknown field":  `{"name":"gh","env":"T","hosts":["a.example.com"],"header":"Authorization","value":"x"}`,
	}
	for name, s := range bad {
		if _, err := Parse([]byte(with(s))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The service keeps policies as JSON and reads them again, so what it writes
// must be a policy too. That has no null.
func TestEncodedPolicyParses(t *testing.T) {
	p, err := Parse([]byte(strings.Replace(valid, `"network": {`, `"network": {"secrets": [{"name":"llm","env":"LLAMA_API_KEY","verify":true}],`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	text, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Parse(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if again.Hash() != p.Hash() {
		t.Error("another hash")
	}
}

func TestVMSecrets(t *testing.T) {
	with := func(_, secrets string) string {
		return strings.Replace(valid, `"network": {`, `"network": {"secrets": [`+secrets+`],`, 1)
	}
	const route = ""
	ok := []string{
		with(route, `{"name":"llm","env":"LLM_TOKEN","hosts":["gpu-service.scuro"],"header":"Authorization","format":"Bearer {secret}"}`),
		with("", `{"name":"llm","env":"LLAMA_API_KEY","verify":true}`),
	}
	for _, p := range ok {
		if _, err := Parse([]byte(p)); err != nil {
			t.Errorf("%v", err)
		}
	}
	bad := map[string]string{
		"no route":     with("", `{"name":"llm","env":"T","hosts":["other-vm.scuro"],"header":"Authorization"}`),
		"mixed hosts":  with(route, `{"name":"llm","env":"T","hosts":["gpu-service.scuro","example.com"],"header":"Authorization"}`),
		"verify+hosts": with(route, `{"name":"llm","env":"T","verify":true,"hosts":["gpu-service.scuro"]}`),
		"verify+hdr":   with("", `{"name":"llm","env":"T","verify":true,"header":"Authorization"}`),
		"bad vm name":  with(route, `{"name":"llm","env":"T","hosts":["Bad_.scuro"],"header":"Authorization"}`),
	}
	for n, p := range bad {
		if _, err := Parse([]byte(p)); err == nil {
			t.Errorf("%s: accepted", n)
		}
	}
}

func TestBandwidthAndBudget(t *testing.T) {
	with := func(extra string) string { return strings.Replace(valid, `"network": {`, `"network": {`+extra+`,`, 1) }
	for name, doc := range map[string]string{
		"up only":  with(`"bandwidth":{"up_mbit":10}`),
		"both":     with(`"bandwidth":{"up_mbit":10,"down_mbit":100}`),
		"budget":   with(`"byte_budget":{"upload_mib":500,"period":"day"}`),
		"per dest": with(`"byte_budget":{"download_mib":1024,"per_destination":true,"period":"hour"}`),
	} {
		if _, err := Parse([]byte(doc)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	p, _ := Parse([]byte(with(`"byte_budget":{"upload_mib":1}`)))
	if p.Network.ByteBudget.Period != BudgetRun {
		t.Errorf("period default: %q", p.Network.ByteBudget.Period)
	}
	for name, doc := range map[string]string{
		"empty bandwidth":  with(`"bandwidth":{}`),
		"negative":         with(`"bandwidth":{"up_mbit":-1}`),
		"too fast":         with(`"bandwidth":{"down_mbit":100001}`),
		"empty budget":     with(`"byte_budget":{"period":"day"}`),
		"bad period":       with(`"byte_budget":{"upload_mib":1,"period":"week"}`),
		"too big":          with(`"byte_budget":{"upload_mib":16777217}`),
		"unknown field":    with(`"bandwidth":{"mbit":10}`),
		"per dest no rule": strings.Replace(with(`"byte_budget":{"upload_mib":1,"per_destination":true}`), `"egress": [{"host": "api.example.com", "ports": [443], "access": "full"}, {"cidr": "8.8.8.0/24", "ports": [443], "access": "full"}],`, "", 1),
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestInternalRules(t *testing.T) {
	with := func(rule string) string {
		return strings.Replace(valid, `{"cidr": "8.8.8.0/24", "ports": [443], "access": "full"}`, rule, 1)
	}
	for name, rule := range map[string]string{
		"lan":     `{"cidr":"10.1.2.0/24","ports":[8080],"internal":true,"access":"full"}`,
		"one ip":  `{"cidr":"192.168.1.5/32","ports":[22],"internal":true,"access":"full"}`,
		"ula":     `{"cidr":"fd12:3456::/32","ports":[22],"internal":true,"access":"full"}`,
		"cgnat":   `{"cidr":"100.64.0.0/12","ports":[22],"internal":true,"access":"full"}`,
		"no flag": `{"cidr":"8.8.4.0/24","ports":[22],"access":"full"}`,
	} {
		if _, err := Parse([]byte(with(rule))); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, rule := range map[string]string{
		"private without internal": `{"cidr":"10.1.2.0/24","ports":[8080],"access":"full"}`,
		"loopback":                 `{"cidr":"127.0.0.0/8","ports":[8080],"internal":true,"access":"full"}`,
		"link-local metadata":      `{"cidr":"169.254.169.254/32","ports":[80],"internal":true,"access":"full"}`,
		"all private at once":      `{"cidr":"0.0.0.0/0","ports":[80],"internal":true,"access":"full"}`,
		"too wide":                 `{"cidr":"10.0.0.0/7","ports":[80],"internal":true,"access":"full"}`,
		"alibaba metadata":         `{"cidr":"100.100.100.200/32","ports":[80],"internal":true,"access":"full"}`,
		"cgnat whole":              `{"cidr":"100.64.0.0/10","ports":[80],"internal":true,"access":"full"}`,
		"public with internal":     `{"cidr":"8.8.8.0/24","ports":[443],"internal":true,"access":"full"}`,
		"host rule":                `{"host":"nas.example.com","ports":[443],"internal":true,"access":"full"}`,
		"azure wireserver":         `{"cidr":"168.63.129.16/32","ports":[80],"access":"full"}`,
	} {
		if _, err := Parse([]byte(with(rule))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestHostServices(t *testing.T) {
	doc := func(net string) string {
		return `{"version":1,"name":"w","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},"network":` + net + `}`
	}
	ok := []string{
		`{"host_services":[{"port":8080}]}`,
		`{"host_services":[{"port":8080,"address":"127.0.0.1"},{"port":9000,"address":"192.168.1.20"},{"port":9001,"address":"::1"}]}`,
		`{"host_services":[{"port":8080}],"secrets":[{"name":"k","env":"K","hosts":["host.scuro"],"header":"Authorization"}]}`,
	}
	for _, n := range ok {
		if _, err := Parse([]byte(doc(n))); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
	bad := map[string]string{
		"port 0":          `{"host_services":[{"port":0}]}`,
		"dns port":        `{"host_services":[{"port":53}]}`,
		"duplicate":       `{"host_services":[{"port":8080},{"port":8080}]}`,
		"name not ip":     `{"host_services":[{"port":8080,"address":"localhost"}]}`,
		"unspecified":     `{"host_services":[{"port":8080,"address":"0.0.0.0"}]}`,
		"link-local":      `{"host_services":[{"port":8080,"address":"169.254.169.254"}]}`,
		"mapped":          `{"host_services":[{"port":8080,"address":"::ffff:127.0.0.1"}]}`,
		"unknown field":   `{"host_services":[{"port":8080,"host":"x"}]}`,
		"egress to host":  `{"egress":[{"host":"host.scuro","ports":[8080],"access":"full"}]}`,
		"secret no entry": `{"secrets":[{"name":"k","env":"K","hosts":["host.scuro"],"header":"Authorization"}]}`,
	}
	for name, n := range bad {
		if _, err := Parse([]byte(doc(n))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLocalPorts(t *testing.T) {
	doc := func(net string) string {
		return `{"version":1,"name":"w","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},"network":` + net + `}`
	}
	hs := `"host_services":[{"port":8081}],"routes":[{"to":"gpu","port":8080}],`
	ok := []string{
		`{` + hs + `"local_ports":[{"local":8081,"to":"host","port":8081},{"local":8080,"to":"gpu","port":8080}]}`,
	}
	for _, n := range ok {
		if _, err := Parse([]byte(doc(n))); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
	bad := map[string]string{
		"no host service": `{"local_ports":[{"local":8081,"to":"host","port":8081}]}`,
		"wrong host port": `{` + hs + `"local_ports":[{"local":8081,"to":"host","port":9}]}`,
		"no route":        `{` + hs + `"local_ports":[{"local":8080,"to":"gpu","port":9}]}`,
		"proxy port":      `{` + hs + `"local_ports":[{"local":3128,"to":"host","port":8081}]}`,
		"twice":           `{` + hs + `"local_ports":[{"local":8081,"to":"host","port":8081},{"local":8081,"to":"gpu","port":8080}]}`,
		"bad name":        `{` + hs + `"local_ports":[{"local":1,"to":"../x","port":8081}]}`,
		"self":            `{"local_ports":[{"local":1,"to":"w","port":8081}]}`,
	}
	for name, n := range bad {
		if _, err := Parse([]byte(doc(n))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestHash(t *testing.T) {
	a, err := Parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	// Same rules, different spacing and key order: same hash.
	reordered := `{"name":"demo","version":1,"image":{"min_tier":"native"},"resources":{"memory_mib":1024,"vcpus":2},
"gpu":{"devices":["0000:01:00.0","0000:01:00.1"],"mode":"vfio"},
"network":{"routes":[{"port":8000,"to":"gpu-service"}],"egress":[{"ports":[443],"access":"full","host":"api.example.com"},{"access":"full","ports":[443],"cidr":"8.8.8.0/24"}]}}`
	b, err := Parse([]byte(reordered))
	if err != nil {
		t.Fatal(err)
	}
	if a.Hash() == "" || !strings.HasPrefix(a.Hash(), "sha256:") || len(a.Hash()) != 7+64 {
		t.Fatalf("bad hash %q", a.Hash())
	}
	if a.Hash() != b.Hash() {
		t.Errorf("equal policies differ: %s vs %s", a.Hash(), b.Hash())
	}
	// A different rule gives a different hash.
	c, err := Parse([]byte(strings.Replace(valid, `"ports": [443], "access": "full"}, {"cidr"`, `"ports": [443, 80], "access": "full"}, {"cidr"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if a.Hash() == c.Hash() {
		t.Error("changed policy kept its hash")
	}
}

func TestGPUDriverAndKernel(t *testing.T) {
	withKernel := func(kernel, gpu string) string {
		doc := replace(t, `"name": "demo",`, `"name": "demo", "boot": {"kernel": "`+kernel+`"},`)
		return strings.Replace(doc, `"mode": "vfio"`, `"mode": "vfio"`+gpu, 1)
	}
	p, err := Parse([]byte(withKernel("gpu", `, "driver": "nvidia-595-112-07"`)))
	if err != nil {
		t.Fatal(err)
	}
	if p.Boot.Kernel != KernelGPU || p.GPU.Driver != "nvidia-595-112-07" {
		t.Fatalf("parsed %+v %+v", p.Boot, p.GPU)
	}
	if _, err := Parse([]byte(withKernel("cpu", ""))); err != nil {
		t.Fatalf("boot.kernel cpu alone: %v", err)
	}
	for name, doc := range map[string]string{
		"driver on cpu kernel": withKernel("cpu", `, "driver": "nvidia-595"`),
		"bad driver name":      withKernel("gpu", `, "driver": "../x"`),
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestGPUCard(t *testing.T) {
	devs := `"devices": ["0000:01:00.0", "0000:01:00.1"]`
	for _, card := range []string{`"card": "auto"`, `"card": "0000:01:00.0"`} {
		p, err := Parse([]byte(replace(t, devs, card)))
		if err != nil {
			t.Fatalf("%s: %v", card, err)
		}
		if p.GPU.Card == "" || len(p.GPU.Devices) != 0 {
			t.Errorf("%s: parsed %+v", card, p.GPU)
		}
	}
	for name, doc := range map[string]string{
		"card and devices": replace(t, devs, devs+`, "card": "auto"`),
		"bad card":         replace(t, devs, `"card": "first"`),
		"card without gpu": replace(t, `"gpu": {"mode": "vfio", `+devs+`}`, `"gpu": {"mode": "none", "card": "auto"}`),
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRenameKeepsEveryOtherField(t *testing.T) {
	src := []byte(`{"version":1,"name":"debian","image":{"min_tier":"native"},
 "resources":{"vcpus":2,"memory_mib":512,"vault_mib":64},"gpu":{"mode":"none"},"network":{"host_exec":true}}`)
	out, err := Rename(src, "work")
	if err != nil {
		t.Fatal(err)
	}
	p, err := Parse(out)
	if err != nil || p.Name != "work" || p.Resources.VaultMiB != 64 || !p.Network.HostExec {
		t.Fatalf("%v %+v", err, p)
	}
	if _, err := Rename(src, "Bad Name"); err == nil {
		t.Error("an invalid name was accepted")
	}
	if _, err := Rename([]byte(`{"version":1}`), "work"); err == nil {
		t.Error("an invalid policy was renamed")
	}
}

func TestImageName(t *testing.T) {
	src := []byte(`{"version":1,"name":"debian-gpu","image":{"min_tier":"native"},"resources":{"vcpus":2,"memory_mib":512},"gpu":{"mode":"none"}}`)
	p, err := Parse(src)
	if err != nil || p.ImageName() != "debian-gpu" {
		t.Fatalf("without image.name: %v %q", err, p.ImageName())
	}
	out, err := SetImageName(src, "debian")
	if err != nil {
		t.Fatal(err)
	}
	if p, err = Parse(out); err != nil || p.ImageName() != "debian" || p.Image.MinTier != TierNative || p.Resources.MemoryMiB != 512 {
		t.Fatalf("with image.name: %v %+v", err, p)
	}
	if out, err = SetImageName(out, ""); err != nil || strings.Contains(string(out), `"name": "debian"`) {
		t.Fatalf("removing image.name: %v\n%s", err, out)
	}
	for _, bad := range []string{"../x", "Debian", ".hidden"} {
		if _, err := SetImageName(src, bad); err == nil {
			t.Errorf("image.name %q accepted", bad)
		}
	}
}
