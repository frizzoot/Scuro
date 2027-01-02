package daemon

import (
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"scuro/internal/credential"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/proto"
	"scuro/internal/router"
)

func readPolicy(network string) string {
	return `{"version":1,"name":"demo","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":256},"gpu":{"mode":"none"},"network":{` + network + `}}`
}

// readVM starts demo with live and then saves other rules for its next start.
func readVM(t *testing.T, live, saved string) (*Daemon, *router.VM) {
	t.Helper()
	d, _ := newLife(t)
	if strings.Contains(live, keyCheck) {
		var err error
		if d.Secrets, err = OpenSecrets(""); err != nil {
			t.Fatal(err)
		}
		key, err := credential.NewScalar(credential.APIKey, "made-up-key")
		if err != nil {
			t.Fatal(err)
		}
		if err := d.setTypedSecret(1000, "llm", key, 0); err != nil {
			t.Fatal(err)
		}
	}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: live, Image: "base"}))
	if saved != "" {
		sv, _ := d.saved().Get("demo")
		sv.Policy = saved
		if err := d.saved().Put(sv); err != nil {
			t.Fatal(err)
		}
	}
	v, ok := d.VMs.ByName("demo")
	if !ok {
		t.Fatal("not running")
	}
	return d, v
}

func access(t *testing.T, d *Daemon, host string, port int) (live, saved string) {
	t.Helper()
	if v, ok := d.VMs.ByName("demo"); ok {
		live = router.HostAccess(v.Pol(), host, port)
	}
	sv, _ := d.saved().Get("demo")
	p, err := policy.Parse([]byte(sv.Policy))
	if err != nil {
		t.Fatal(err)
	}
	return live, router.HostAccess(p, host, port)
}

const (
	siteRule   = `"egress":[{"host":"api.example.com","ports":[443],"access":"full"}]`
	keyCheck   = `"secrets":[{"name":"llm","env":"LLAMA_API_KEY","verify":true}],`
	siteSecret = `"secrets":[{"name":"token","env":"TOKEN","hosts":["*.example.org"],"header":"Authorization","format":"Bearer {secret}"}]`
)

func TestAllowReadChangesBothBoots(t *testing.T) {
	ask := helperipc.Request{Op: helperipc.OpAllowRead, Name: "demo", AllowRead: "Files.Example.org:443"}
	for name, c := range map[string]struct {
		live, saved string
		want        string // part of the refusal
		changes     int
		savedAsk    int // changes for the next start
	}{
		"same policy":      {readPolicy(siteRule), "", "", 1, 1},
		"other change":     {readPolicy(siteRule), readPolicy(`"egress":[]`), "", 1, 1},
		"saved has it":     {readPolicy(siteRule), readPolicy(`"egress":[{"host":"files.example.org","ports":[443],"access":"read_only"}]`), "", 1, 0},
		"live has it":      {readPolicy(`"egress":[{"host":"files.example.org","ports":[443],"access":"read_only"}]`), readPolicy(siteRule), "", 0, 1},
		"only saved lacks": {readPolicy(`"egress":[{"host":"files.example.org","ports":[443],"access":"read_only"}]`), readPolicy(`"egress":[]`), "", 0, 1},
		"both have it":     {readPolicy(`"egress":[{"host":"*.example.org","ports":[443],"access":"read_only"}]`), "", "may already read", 0, 0},
		"live has full":    {readPolicy(`"egress":[{"host":"files.example.org","ports":[443],"access":"full"}]`), "", "active policy already gives full access", 0, 0},
		"saved has full":   {readPolicy(siteRule), readPolicy(`"egress":[{"host":"*","ports":[443],"access":"full"}]`), "next start already gives full access", 0, 0},
		// This VM checks a key itself, so its secret has no hosts.
		"checks a key":           {readPolicy(keyCheck + siteRule), "", "", 1, 1},
		"checks a key, live has": {readPolicy(keyCheck + `"egress":[{"host":"files.example.org","ports":[443],"access":"read_only"}]`), readPolicy(keyCheck + siteRule), "", 0, 1},
		"port 80 is merged":      {readPolicy(`"egress":[{"host":"files.example.org","ports":[80],"access":"read_only"}]`), "", "", 1, 1},
	} {
		t.Run(name, func(t *testing.T) {
			d, v := readVM(t, c.live, c.saved)
			if got := d.allowReadCheck(v)("files.example.org", 443); got != (c.want == "") {
				t.Errorf("offered: %v", got)
			}
			req := ask
			req.ExpectedInstance = v.Instance
			req.DryRun = true
			before, _ := d.saved().Get("demo")
			r := d.DoAs(1000, req)
			if c.want != "" {
				if !strings.Contains(r.Error, c.want) {
					t.Fatalf("got %+v", r)
				}
				return
			}
			must(t, r)
			if len(r.Apply.Changes) != c.changes || len(r.Apply.SavedChanges) != c.savedAsk || r.Apply.SavedDiffers != (c.savedAsk > 0) || r.Apply.Base == "" || r.Apply.OnlyRemoves || r.Apply.LiveOnly {
				t.Fatalf("preview %+v", r.Apply)
			}
			if now, _ := d.saved().Get("demo"); now.Policy != before.Policy {
				t.Fatal("the preview changed the saved policy")
			}
			req.DryRun, req.ApplyBase = false, r.Apply.Base
			if done := must(t, d.DoAs(1000, req)); len(done.Apply.SavedChanges) != c.savedAsk {
				t.Fatalf("result %+v", done.Apply)
			}
			if l, s := access(t, d, "files.example.org", 443); l != policy.AccessReadOnly || s != policy.AccessReadOnly {
				t.Fatalf("access %q now, %q later", l, s)
			}
			// Nothing else changed in either policy.
			old, _ := policy.Parse([]byte(before.Policy))
			_, was := "", router.HostAccess(old, "api.example.com", 443)
			if _, s := access(t, d, "api.example.com", 443); s != was {
				t.Errorf("the next start has %q for the other site, it was %q", s, was)
			}
			if name == "port 80 is merged" {
				if e := v.Pol().Network.Egress; len(e) != 1 || !slices.Equal(e[0].Ports, []int{80, 443}) {
					t.Errorf("rules %+v", e)
				}
			}
			// The same base again is an old review.
			refused(t, "an old review", d.DoAs(1000, req))
		})
	}
}

func TestAllowReadRefusals(t *testing.T) {
	start := func(t *testing.T) (*Daemon, *router.VM, helperipc.Request) {
		d, v := readVM(t, readPolicy(siteRule), "")
		return d, v, helperipc.Request{Op: helperipc.OpAllowRead, Name: "demo", AllowRead: "files.example.org:443", ExpectedInstance: v.Instance}
	}
	for name, c := range map[string]struct {
		uid  int
		edit func(*Daemon, *helperipc.Request)
		want string
	}{
		"other user":  {1001, func(*Daemon, *helperipc.Request) {}, "belongs to"},
		"other boot":  {1000, func(_ *Daemon, r *helperipc.Request) { r.ExpectedInstance = "OLD" }, "restarted or was replaced"},
		"wildcard":    {1000, func(_ *Daemon, r *helperipc.Request) { r.AllowRead = "*.example.org:443" }, "full host name"},
		"no port":     {1000, func(_ *Daemon, r *helperipc.Request) { r.AllowRead = "files.example.org" }, "full host name"},
		"address":     {1000, func(_ *Daemon, r *helperipc.Request) { r.AllowRead = "93.184.216.34:443" }, "IP address"},
		"this host":   {1000, func(_ *Daemon, r *helperipc.Request) { r.AllowRead = "host.scuro:443" }, "cannot get a rule"},
		"local name":  {1000, func(_ *Daemon, r *helperipc.Request) { r.AllowRead = "nas.local:443" }, "cannot get a rule"},
		"dns":         {1000, func(_ *Daemon, r *helperipc.Request) { r.AllowRead = "files.example.org:53" }, "cannot get a rule"},
		"inspection":  {1000, func(d *Daemon, _ *helperipc.Request) { d.NoInspect = true }, "inspection is off"},
		"extra field": {1000, func(_ *Daemon, r *helperipc.Request) { r.Policy = "{}" }, "accepts only"},
	} {
		t.Run(name, func(t *testing.T) {
			d, _, req := start(t)
			for _, dry := range []bool{true, false} {
				r := req
				r.DryRun = dry
				c.edit(d, &r)
				if got := d.DoAs(c.uid, r); !strings.Contains(got.Error, c.want) {
					t.Errorf("dry %t: %+v", dry, got)
				}
			}
			if l, s := access(t, d, "files.example.org", 443); l != "" || s != "" {
				t.Errorf("access %q, %q", l, s)
			}
		})
	}
	t.Run("changed after the review", func(t *testing.T) {
		d, _, req := start(t)
		req.DryRun = true
		base := must(t, d.DoAs(1000, req)).Apply.Base
		sv, _ := d.saved().Get("demo")
		sv.Policy = readPolicy(`"egress":[]`)
		if err := d.saved().Put(sv); err != nil {
			t.Fatal(err)
		}
		req.DryRun, req.ApplyBase = false, base
		refused(t, "a changed saved policy", d.DoAs(1000, req))
	})
	t.Run("field on another op", func(t *testing.T) {
		d, _, _ := start(t)
		refused(t, "apply with allow_read", d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: readPolicy(siteRule), AllowRead: "x.example.org:443"}))
	})
	t.Run("too many rules", func(t *testing.T) {
		var rules []string
		for i := range policy.MaxEgressRules {
			rules = append(rules, fmt.Sprintf(`{"host":"n%d.example.com","ports":[443],"access":"full"}`, i))
		}
		d, v := readVM(t, readPolicy(`"egress":[`+strings.Join(rules, ",")+`]`), "")
		if got := d.DoAs(1000, helperipc.Request{Op: helperipc.OpAllowRead, Name: "demo", AllowRead: "files.example.org:443"}); !strings.Contains(got.Error, "limit is") {
			t.Errorf("%+v", got)
		}
		if d.allowReadCheck(v)("files.example.org", 443) {
			t.Error("offered")
		}
	})
}

// A stored secret for the site, now or at the next start, needs a look at the
// policy itself.
func TestAllowReadKeepsSecretsHome(t *testing.T) {
	p := func(doc string) *policy.Policy {
		p, err := policy.Parse([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	plain, secret := p(readPolicy(siteRule)), p(readPolicy(siteSecret+`,"egress":[{"host":"a.example.org","ports":[443],"access":"full"}]`))
	for name, c := range map[string][2]*policy.Policy{"now": {secret, plain}, "next start": {plain, secret}} {
		if _, err := planRead(c[0], c[1], "files.example.org", 443); err == nil || !strings.Contains(err.Error(), "stored secret") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := planRead(secret, secret, "files.example.net", 443); err != nil {
		t.Error(err)
	}
}

func TestAllowReadStoppedVM(t *testing.T) {
	d, _ := newLife(t)
	if err := d.saved().Put(SavedVM{Name: "demo", Image: "base", Owner: 1000, Policy: readPolicy(siteRule)}); err != nil {
		t.Fatal(err)
	}
	req := helperipc.Request{Op: helperipc.OpAllowRead, Name: "demo", AllowRead: "files.example.org:443"}
	bound := req
	bound.ExpectedInstance = "BOOT"
	refused(t, "an instance of a stopped VM", d.DoAs(1000, bound))
	refused(t, "another user", d.DoAs(1001, req))
	if r := must(t, d.DoAs(1000, req)); r.Apply.Live {
		t.Fatalf("%+v", r.Apply)
	}
	if _, s := access(t, d, "files.example.org", 443); s != policy.AccessReadOnly {
		t.Fatal(s)
	}
	refused(t, "the same rule again", d.DoAs(1000, req))
}

// The saved definition of another account is neither changed nor described.
func TestAllowReadLiveOnly(t *testing.T) {
	d, _ := readVM(t, readPolicy(siteRule), "")
	sv, _ := d.saved().Get("demo")
	sv.Owner, sv.Policy = 1001, readPolicy(`"egress":[{"host":"private.example.net","ports":[443],"access":"full"}]`)
	if err := d.saved().Put(sv); err != nil {
		t.Fatal(err)
	}
	req := helperipc.Request{Op: helperipc.OpAllowRead, Name: "demo", AllowRead: "files.example.org:443", DryRun: true}
	r := must(t, d.DoAs(1000, req))
	text, _ := json.Marshal(r)
	if !r.Apply.LiveOnly || len(r.Apply.SavedChanges) != 0 || strings.Contains(string(text), "private") {
		t.Fatalf("%s", text)
	}
	req.DryRun = false
	if r := must(t, d.DoAs(1000, req)); !r.Apply.SaveFailed || !r.Apply.LiveOnly {
		t.Fatalf("%+v", r.Apply)
	}
	if now, _ := d.saved().Get("demo"); now.Policy != sv.Policy {
		t.Error("the policy of the other account changed")
	}
}

// Without a saved definition, the change has no next start. The result says so,
// also without a preview.
func TestAllowReadUnsaved(t *testing.T) {
	d, _ := readVM(t, readPolicy(siteRule), "")
	if err := d.saved().Delete("demo"); err != nil {
		t.Fatal(err)
	}
	for _, dry := range []bool{true, false} {
		r := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpAllowRead, Name: "demo", AllowRead: "files.example.org:443", DryRun: dry}))
		if !r.Apply.LiveOnly || r.Apply.SaveFailed || len(r.Apply.SavedChanges) != 0 {
			t.Errorf("dry %t: %+v", dry, r.Apply)
		}
	}
}

func TestActivityOffersRead(t *testing.T) {
	// Rules with other ports do not decide about port 443.
	d, v := readVM(t, readPolicy(`"egress":[{"host":"api.example.com","ports":[443],"access":"full"},
		{"host":"git.example.org","ports":[22],"access":"full"},{"host":"mirror.example.org","ports":[80],"access":"read_only"}]`), "")
	r := router.New(d.VMs, d.Log)
	try(t, r, v, "git.example.org", 443)
	try(t, r, v, "mirror.example.org", 443)
	try(t, r, v, "files.example.org", 443)
	try(t, r, v, "files.example.org", 22)
	try(t, r, v, "nas.local", 443)
	try(t, r, v, "api.example.com", 80)
	offered := func() (out []string) {
		for _, e := range must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpNetActivity, Name: "demo"})).NetActivity.Entries {
			if e.CanAllowRead {
				out = append(out, fmt.Sprintf("%s:%d", e.Host, e.Port))
			}
		}
		slices.Sort(out)
		return out
	}
	if got := offered(); !slices.Equal(got, []string{"files.example.org:443", "git.example.org:443", "mirror.example.org:443"}) {
		t.Errorf("offered %v", got)
	}
	// In force, the rule can still be missing for the next start.
	allowed := readPolicy(`"egress":[{"host":"files.example.org","ports":[443],"access":"read_only"}]`)
	live, err := policy.Parse([]byte(allowed))
	if err != nil {
		t.Fatal(err)
	}
	for saved, want := range map[string]bool{readPolicy(siteRule): true, allowed: false} {
		d, v := readVM(t, readPolicy(siteRule), saved)
		v.SetPolicy(live)
		if got := d.allowReadCheck(v)("files.example.org", 443); got != want {
			t.Errorf("saved %s: offered %v", saved, got)
		}
	}
	d.NoInspect = true
	if got := offered(); got != nil {
		t.Errorf("offered %v without inspection", got)
	}
}

// try connects as the VM and expects a refusal.
func try(t *testing.T, r *router.Router, v *router.VM, host string, port int) {
	t.Helper()
	if code := proto.CodeDenied; connectAs(t, r, v, host, port) != code {
		t.Fatalf("%s:%d was not refused", host, port)
	}
}

func connectAs(t *testing.T, r *router.Router, v *router.VM, host string, port int) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go r.Serve(l, func(net.Conn) (uint32, bool) { return v.CID, true })
	guest, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer guest.Close()
	guest.SetDeadline(time.Now().Add(3 * time.Second))
	if err := proto.Write(guest, proto.TypeConnectRequest, proto.ConnectRequest{Host: host, Port: port}); err != nil {
		t.Fatal(err)
	}
	var rep proto.ConnectReply
	if err := proto.Read(guest, proto.TypeConnectReply, &rep); err != nil {
		t.Fatal(err)
	}
	return rep.Code
}
