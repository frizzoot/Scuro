package app

import (
	"encoding/json"
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"scuro/internal/policy"
)

// overrideBase has one of every rule that PolicyChanges pairs.
const overrideBase = `{
  "version": 1,
  "name": "demo",
  "image": {"name": "debian", "min_tier": "native", "digests": ["sha256:` + digestA + `"]},
  "resources": {"vcpus": 2, "memory_mib": 2048, "scratch_mib": 128},
  "gpu": {"mode": "vfio", "card": "0000:01:00.0"},
  "boot": {"disk": "ephemeral"},
  "network": {
    "egress": [
      {"host": "api.example.com", "ports": [443], "access": "read_only"},
      {"host": "deb.debian.org", "ports": [80, 443], "access": "read_only"}
    ],
    "host_services": [{"port": 8080}, {"port": 9090}],
    "local_ports": [{"local": 5000, "to": "host", "port": 8080}],
    "listen": [{"port": 22, "from": ["host", "web"]}],
    "secrets": [{"name": "demo", "env": "DEMO_KEY", "hosts": ["api.example.com", "api2.example.com"], "header": "X-Api-Key"}],
    "bandwidth": {"up_mbit": 10, "down_mbit": 50},
    "byte_budget": {"upload_mib": 100, "download_mib": 1000, "period": "day"},
    "inspect_requests_per_minute": 60,
    "connect_rate": {"per_second": 5, "burst": 10}
  }
}`

const (
	digestA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digestB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// overridePolicy is the base policy changed by edit, written out and read
// back through the parser, as a policy file would be.
func overridePolicy(t *testing.T, edit func(*policy.Policy)) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte(overrideBase))
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(p)
	}
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	// A receiving credential leaves its hosts out.
	data = []byte(strings.ReplaceAll(string(data), `"hosts":null,`, ""))
	q, err := policy.Parse(data)
	if err != nil {
		t.Fatalf("invalid fixture: %v", err)
	}
	return q
}

func hasLine(lines []string, want string) bool {
	return slices.ContainsFunc(lines, func(l string) bool { return strings.Contains(l, want) })
}

// Each change is named with what it was and what it becomes, alone and
// beside a second grant.
func TestPolicyChangesNamesEachChange(t *testing.T) {
	installed := overridePolicy(t, nil)
	for _, c := range []struct {
		name string
		edit func(*policy.Policy)
		want []string
	}{
		{"read-only to full", func(p *policy.Policy) { p.Network.Egress[0].Access = policy.AccessFull },
			[]string{"Access to api.example.com on port 443 changes from read-only to full. Programs in the VM can send data there."}},
		{"full Internet", func(p *policy.Policy) {
			p.Network.Egress = append(p.Network.Egress, policy.EgressRule{Host: policy.AnyHost, Ports: []int{22, 443}, Access: policy.AccessFull})
		}, []string{"Adds full access to any public site on ports 22, 443. Full Internet. This VM can send data to any site."}},
		{"read-only web", func(p *policy.Policy) {
			p.Network.Egress = append(p.Network.Egress, policy.EgressRule{Host: policy.AnyHost, Ports: []int{443}, Access: policy.AccessReadOnly})
		}, []string{"Adds read-only access to any public site on port 443."}},
		{"host service address", func(p *policy.Policy) { p.Network.HostServices[0].Address = "192.168.1.5" },
			[]string{"Host service on port 8080 changes from 127.0.0.1 to 192.168.1.5."}},
		{"credential mode", func(p *policy.Policy) {
			s := &p.Network.Secrets[0]
			s.Verify, s.Hosts, s.Header = true, nil, ""
		}, []string{"The credential demo changes from a placeholder to its real value, in DEMO_KEY in the VM. Programs in the VM can read it."}},
		{"credential recipients, header and format", func(p *policy.Policy) {
			s := &p.Network.Secrets[0]
			s.Hosts, s.Header, s.Format = []string{"api.example.com", "other.example.com"}, "Authorization", "Bearer {secret}"
		}, []string{
			"The credential demo may also be sent to other.example.com.",
			"The credential demo is no longer sent to api2.example.com.",
			"The credential demo is sent in the Authorization header in place of X-Api-Key.",
			`The header format of the credential demo changes from none (only the placeholder is replaced) to "Bearer {secret}".`,
		}},
		{"local port", func(p *policy.Policy) { p.Network.LocalPorts[0].Port = 9090 },
			[]string{"Local port 5000 in the VM leads to host.scuro, port 9090 in place of host.scuro, port 8080."}},
		{"GPU card", func(p *policy.Policy) { p.GPU.Card = policy.GPUCardAuto },
			[]string{"The GPU changes from the card 0000:01:00.0 to the host's card."}},
		{"digest pin", func(p *policy.Policy) { p.Image.Digests = []string{"sha256:" + digestB} },
			[]string{"The image sha256:aaaaaaaaaaaaaaaa... is no longer allowed.", "The image sha256:bbbbbbbbbbbbbbbb... is allowed."}},
		{"bandwidth cap removed", func(p *policy.Policy) { p.Network.Bandwidth = nil },
			[]string{"The speed limit changes from 10 Mbit/s out, 50 Mbit/s in to no limit."}},
		{"byte budget", func(p *policy.Policy) { p.Network.ByteBudget.DownloadMiB, p.Network.ByteBudget.Period = 0, "" },
			[]string{"The data limit changes from 100 MiB out, 1000 MiB in per day to 100 MiB out, no limit in per run."}},
		{"inspection rate", func(p *policy.Policy) { p.Network.InspectRequestsPerMinute = 0 },
			[]string{"The request limit for read-only sites changes from 60 to 600 requests per minute to each site."}},
		{"connection rate", func(p *policy.Policy) { p.Network.ConnectRate = nil },
			[]string{"The connection limit changes from 5 per second, bursts of 10 to 20 per second, bursts of 40."}},
		{"ephemeral disk", func(p *policy.Policy) { p.Boot.Disk = "" },
			[]string{"The VM's disk changes from a fresh copy for each run to kept between runs."}},
		{"image name", func(p *policy.Policy) { p.Image.Name = "base" },
			[]string{"The image changes from debian to base."}},
		{"minimum tier", func(p *policy.Policy) { p.Image.MinTier = policy.TierOCI },
			[]string{"The image rule changes from signed images only to signed images, or container images allowed by their digest. Images with a weaker check can then start."}},
		{"pins removed", func(p *policy.Policy) { p.Image.Digests = nil },
			[]string{"Removes the list of allowed images, so any image that meets the image rule can start."}},
		{"internal scope", func(p *policy.Policy) {
			p.Network.Egress = append(p.Network.Egress, policy.EgressRule{CIDR: "10.0.0.0/8", Ports: []int{22}, Access: policy.AccessFull, Internal: true})
		}, []string{"Adds full access to 10.0.0.0/8 (private network) on port 22. Programs in the VM can send data there."}},
		{"protection off", func(p *policy.Policy) { p.Resources.ScratchEncryption = policy.ScratchEncryptOff },
			[]string{"Switches off scratch encryption (insecure)."}},
		{"listen", func(p *policy.Policy) { p.Network.Listen[0].From = []string{"host", "db"} },
			[]string{"Port 22 opens to the VM db.", "Port 22 no longer opens to the VM web."}},
		{"removed rule", func(p *policy.Policy) { p.Network.Egress = p.Network.Egress[:1] },
			[]string{"Removes read-only access to deb.debian.org on ports 80, 443."}},
	} {
		alone, complete := PolicyChanges(installed, overridePolicy(t, c.edit))
		both, bothComplete := PolicyChanges(installed, overridePolicy(t, func(p *policy.Policy) {
			c.edit(p)
			p.Network.HostExec = true
		}))
		if !complete || !bothComplete {
			t.Errorf("%s: a difference is left unnamed", c.name)
		}
		for _, w := range c.want {
			if !slices.Contains(alone, w) {
				t.Errorf("%s alone: %q lacks %q", c.name, alone, w)
			}
			if !slices.Contains(both, w) || !slices.Contains(both, HostExecLine) {
				t.Errorf("%s with host commands: %q lacks %q", c.name, both, w)
			}
		}
		if hasLine(alone, "Other") {
			t.Errorf("%s: generic line %q", c.name, alone)
		}
	}
}

// Settings that mean the same, and rules in another order, are no change;
// nor are sizes.
func TestPolicyChangesSameMeaning(t *testing.T) {
	installed := overridePolicy(t, nil)
	same := overridePolicy(t, func(p *policy.Policy) {
		n := &p.Network
		n.Egress[0], n.Egress[1] = n.Egress[1], n.Egress[0]
		n.Egress[0].Ports = []int{443, 80}
		n.Egress[0].Protocol = policy.ProtoTCP
		n.Listen[0].From = []string{"web", "host"}
		n.Secrets[0].Hosts = []string{"api2.example.com", "api.example.com"}
		n.HostServices[0].Address = "127.0.0.1"
		n.HostServices[0], n.HostServices[1] = n.HostServices[1], n.HostServices[0]
		n.EndToEnd = policy.EndToEndRequired
		n.ByteBudget.Period = policy.BudgetDay
		p.Resources.VCPUs, p.Resources.MemoryMiB, p.Resources.VaultMiB = 8, 8192, 4096
		p.Name = "other"
	})
	if lines, complete := PolicyChanges(installed, same); lines != nil || !complete {
		t.Errorf("same meaning: %q complete %v", lines, complete)
	}
	defaults := overridePolicy(t, func(p *policy.Policy) {
		p.Network.InspectRequestsPerMinute = 0
		p.Network.ConnectRate = nil
	})
	written := overridePolicy(t, func(p *policy.Policy) {
		p.Network.InspectRequestsPerMinute = policy.DefaultInspectRPM
		rate := policy.DefaultConnectRate
		p.Network.ConnectRate = &rate
	})
	if lines, _ := PolicyChanges(defaults, written); lines != nil {
		t.Errorf("defaults written out: %q", lines)
	}
}

// A full rule beside a read-only one for the same host wins, as in the
// router, so adding the read-only rule changes nothing.
func TestPolicyChangesFullWins(t *testing.T) {
	full := overridePolicy(t, func(p *policy.Policy) { p.Network.Egress[0].Access = policy.AccessFull })
	both := overridePolicy(t, func(p *policy.Policy) {
		p.Network.Egress[0].Access = policy.AccessFull
		p.Network.Egress = append(p.Network.Egress, policy.EgressRule{Host: "api.example.com", Ports: []int{443}, Access: policy.AccessReadOnly})
	})
	if lines, _ := PolicyChanges(full, both); lines != nil {
		t.Errorf("a read-only rule under a full one: %q", lines)
	}
}

// Credentials that cannot be paired by name are named in full.
func TestPolicyChangesUnpairedCredentials(t *testing.T) {
	installed := overridePolicy(t, nil)
	swapped := overridePolicy(t, func(p *policy.Policy) {
		p.Network.Secrets = []policy.SecretRule{{Name: "other", Env: "OTHER_KEY", Verify: true}}
	})
	lines, complete := PolicyChanges(installed, swapped)
	for _, w := range []string{
		"Removes the credential demo: the VM holds a placeholder in DEMO_KEY, and the real value is sent only to api.example.com and api2.example.com, in the X-Api-Key header.",
		"Adds the credential other, a General or API key credential: its real value is in OTHER_KEY in the VM.",
	} {
		if !slices.Contains(lines, w) {
			t.Errorf("%q lacks %q", lines, w)
		}
	}
	if !complete {
		t.Error("credential change left unnamed")
	}
}

// A difference no line names makes the comparison incomplete, so the
// caller shows both policies in full.
func TestPolicyChangesIncomplete(t *testing.T) {
	a := overridePolicy(t, nil)
	b := *a
	b.Version++
	if _, complete := PolicyChanges(a, &b); complete {
		t.Error("an unnamed difference counted as complete")
	}
}

// Every field of a policy is either named by PolicyChanges or left out on
// purpose. A field added to the schema stays in unlisted, and so makes a
// comparison incomplete, until it is described.
func TestPolicyChangesCoversEveryField(t *testing.T) {
	var p policy.Policy
	fill(reflect.ValueOf(&p).Elem())
	want := policy.Policy{Version: p.Version}
	if got := unlisted(&p); !reflect.DeepEqual(got, want) {
		t.Errorf("fields not described or left out on purpose: %+v", got)
	}
}

// fill sets every field reachable from v to a value that is not zero.
func fill(v reflect.Value) {
	switch v.Kind() {
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			fill(v.Field(i))
		}
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem())
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0))
	case reflect.String:
		v.SetString("x")
	case reflect.Int:
		v.SetInt(1)
	case reflect.Bool:
		v.SetBool(true)
	}
}

func TestPolicyTextDiff(t *testing.T) {
	a := []byte("{\n  \"a\": 1,\n  \"b\": 2,\n  \"c\": 3,\n  \"d\": 4,\n  \"e\": 5,\n  \"f\": 6\n}\n")
	b := []byte("{\n  \"a\": 1,\n  \"b\": 2,\n  \"c\": 3,\n  \"d\": 4,\n  \"e\": 5,\n  \"f\": 7\n}\n")
	if d := PolicyTextDiff(a, a, 2); d != nil {
		t.Errorf("same text: %q", d)
	}
	want := []string{"  ...", `    "e": 5,`, `-   "f": 6`, `+   "f": 7`, "  }"}
	if d := PolicyTextDiff(a, b, 1); !slices.Equal(d, want) {
		t.Errorf("got %q, want %q", d, want)
	}
	if d := PolicyTextDiff(a, b, -1); len(d) != 9 {
		t.Errorf("whole text: %q", d)
	}
}

// rebuild returns the two texts a whole comparison was made from.
func rebuild(t *testing.T, d []string) (from, to string) {
	t.Helper()
	var a, b []string
	for _, l := range d {
		switch l[:2] {
		case "  ":
			a, b = append(a, l[2:]), append(b, l[2:])
		case "- ":
			a = append(a, l[2:])
		case "+ ":
			b = append(b, l[2:])
		default:
			t.Fatalf("bad line %q", l)
		}
	}
	return strings.Join(a, "\n"), strings.Join(b, "\n")
}

func numbered(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s%d", prefix, i)
	}
	return out
}

func TestPolicyTextCompareCases(t *testing.T) {
	join := func(ls ...[]string) string { return strings.Join(slices.Concat(ls...), "\n") }
	// side is the number of lines on each side that fit the table exactly.
	side := 0
	for (side+2)*(side+2) <= policyDiffCells {
		side++
	}
	cases := map[string]struct {
		from, to string
		block    bool
	}{
		"pure addition":         {join(numbered("a", 5)), join(numbered("a", 5), []string{"new"}), false},
		"pure deletion":         {join(numbered("a", 5)), join(numbered("a", 4)), false},
		"from empty":            {"", join(numbered("a", 3)), false},
		"to empty":              {join(numbered("a", 3)), "", false},
		"change at the start":   {join([]string{"x"}, numbered("a", 9)), join([]string{"y"}, numbered("a", 9)), false},
		"change at the end":     {join(numbered("a", 9), []string{"x"}), join(numbered("a", 9), []string{"y"}), false},
		"repeated lines":        {"}\n}\nx\n}\n}", "}\n}\n}\ny\n}", false},
		"disjoint below budget": {join(numbered("a", side)), join(numbered("b", side)), false},
		"disjoint above budget": {join(numbered("a", side+1)), join(numbered("b", side+1)), true},
		"large inside context":  {join(numbered("c", 4), numbered("a", 2000), numbered("c", 4)), join(numbered("c", 4), numbered("b", 2000), numbered("c", 4)), true},
	}
	for name, c := range cases {
		whole, block := PolicyTextCompare([]byte(c.from), []byte(c.to), -1)
		if block != c.block {
			t.Errorf("%s: block %v, want %v", name, block, c.block)
		}
		if from, to := rebuild(t, whole); from != c.from || to != c.to {
			t.Errorf("%s: the comparison does not rebuild both texts", name)
		}
		for _, ctx := range []int{0, 2, 3} {
			d := PolicyTextDiff([]byte(c.from), []byte(c.to), ctx)
			var changed int
			for _, l := range d {
				if l[0] != ' ' {
					changed++
				}
			}
			var want int
			for _, l := range whole {
				if l[0] != ' ' {
					want++
				}
			}
			if changed != want || changed == 0 {
				t.Errorf("%s context %d: %d changed lines, want %d", name, ctx, changed, want)
			}
		}
	}
	// A block keeps the matching lines around it as context.
	d, _ := PolicyTextCompare([]byte(cases["large inside context"].from), []byte(cases["large inside context"].to), 1)
	if d[0] != "  ..." || d[1] != "  c3" || d[len(d)-1] != "  ..." || d[len(d)-2] != "  c0" {
		t.Errorf("block context: %q ... %q", d[:2], d[len(d)-2:])
	}
}

// bigPolicyPair is two texts near the policy size limit with many short
// lines and nothing in common, the worst case for a line comparison.
func bigPolicyPair() (a, b []byte) {
	return []byte(strings.Join(numbered("a", 10500), "\n")), []byte(strings.Join(numbered("b", 10500), "\n"))
}

func TestPolicyTextDiffMemory(t *testing.T) {
	a, b := bigPolicyPair()
	if len(a) < 60<<10 {
		t.Fatalf("fixture is %d bytes", len(a))
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	d := PolicyTextDiff(a, b, 3)
	runtime.ReadMemStats(&after)
	if used := after.TotalAlloc - before.TotalAlloc; used > 16<<20 {
		t.Errorf("one comparison allocated %d MiB", used>>20)
	}
	if len(d) != 21000 {
		t.Errorf("%d lines, want every changed line", len(d))
	}
}

func BenchmarkPolicyTextDiffWorst(b *testing.B) {
	x, y := bigPolicyPair()
	b.ReportAllocs()
	for b.Loop() {
		PolicyTextDiff(x, y, 3)
	}
}
