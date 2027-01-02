package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"scuro/internal/chansec"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

type fakeHelper struct {
	running map[string]uint32
	next    uint32
	last    helperipc.Request
	liar    bool // reports no end-to-end identity whatever the policy says
}

func (f *fakeHelper) Do(req helperipc.Request) (*helperipc.Response, error) {
	f.last = req
	switch req.Op {
	case helperipc.OpLogs:
		return &helperipc.Response{Log: "hello\n"}, nil
	case helperipc.OpStart:
		name := "demo"
		if strings.Contains(req.Policy, `"other"`) {
			name = "other"
		}
		f.running[name] = f.next
		f.next++
		// Like the real helper: end to end unless the policy opts out.
		e2e := helperipc.EndToEndOn
		if strings.Contains(req.Policy, `"end_to_end": "off_insecure"`) {
			e2e = ""
		}
		if f.liar {
			e2e = ""
		}
		return &helperipc.Response{VMs: []helperipc.VMInfo{{Name: name, CID: f.running[name], EndToEnd: e2e}}}, nil
	case helperipc.OpPeerIdentity:
		return &helperipc.Response{PeerIdentity: &helperipc.RouterIdentity{Public: make([]byte, 32), Cert: []byte("secret-cert-bytes")}}, nil
	case helperipc.OpStop:
		delete(f.running, req.Name)
		return &helperipc.Response{}, nil
	case helperipc.OpStorageNameCheck:
		return &helperipc.Response{}, nil
	case helperipc.OpList:
		var out []helperipc.VMInfo
		for n, c := range f.running {
			out = append(out, helperipc.VMInfo{Name: n, CID: c})
		}
		return &helperipc.Response{VMs: out}, nil
	}
	return &helperipc.Response{Error: "nope"}, nil
}

const pol = `{"version":1,"name":"demo","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},"network":{}}`

func newD() (*Daemon, *fakeHelper) {
	h := &fakeHelper{running: map[string]uint32{}, next: 1000}
	return &Daemon{Helper: h, VMs: NewRegistry(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, h
}

func TestStartRegistersAndStopUnregisters(t *testing.T) {
	d, _ := newD()
	if r := d.Do(helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}); r.Error != "" {
		t.Fatal(r.Error)
	}
	v, ok := d.VMs.ByCID(1000)
	if !ok || v.Name != "demo" || v.Policy == nil {
		t.Fatalf("not registered: %+v", v)
	}
	d.Do(helperipc.Request{Op: helperipc.OpStop, Name: "demo"})
	if _, ok := d.VMs.ByCID(1000); ok {
		t.Fatal("still registered after stop")
	}
}

func TestBadPolicyNeverReachesHelper(t *testing.T) {
	d, h := newD()
	if r := d.Do(helperipc.Request{Op: helperipc.OpStart, Policy: `{"version":1}`, Image: "base"}); r.Error == "" {
		t.Fatal("accepted")
	}
	if len(h.running) != 0 {
		t.Fatal("helper was called")
	}
}

func TestSyncDropsExitedVMs(t *testing.T) {
	d, h := newD()
	d.Do(helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"})
	delete(h.running, "demo") // VM exited on its own
	d.Do(helperipc.Request{Op: helperipc.OpList})
	if _, ok := d.VMs.ByName("demo"); ok {
		t.Fatal("exited VM still routable")
	}
}

func TestNameMismatchRejected(t *testing.T) {
	d, _ := newD()
	p := strings.Replace(pol, `"network":{}`, `"network":{"routes":[{"to":"other","port":1}]}`, 1) // fake helper reports "other"
	if r := d.Do(helperipc.Request{Op: helperipc.OpStart, Policy: p, Image: "base"}); r.Error == "" {
		t.Fatal("accepted a helper reply for a different VM")
	}
}

func TestLogsPassesOnlyLogFields(t *testing.T) {
	d, h := newD()
	r := d.Do(helperipc.Request{Op: helperipc.OpLogs, Name: "demo", Lines: 5, Policy: "x", Image: "y"})
	if r.Error != "" || r.Log != "hello\n" {
		t.Fatalf("got %+v", r)
	}
	if want := (helperipc.Request{Op: helperipc.OpLogs, Name: "demo", Lines: 5}); h.last.Op != want.Op || h.last.Name != want.Name || h.last.Lines != want.Lines || h.last.Policy != "" || h.last.Image != "" {
		t.Fatalf("helper got %+v", h.last)
	}
	// The helper compares the owner with that of the log.
	h.last = helperipc.Request{}
	if d.DoAs(0, helperipc.Request{Op: helperipc.OpLogs, Name: "demo", Owner: 7}); h.last.Op != helperipc.OpLogs || h.last.Owner != 0 {
		t.Fatalf("helper got %+v", h.last)
	}
}

// A reader that follows a log asks all the time. It must not wait for a start,
// a stop or a pause, and these must not wait for it.
func TestFollowLogsWithoutTheLock(t *testing.T) {
	d, h := newD()
	d.mu.Lock()
	defer d.mu.Unlock()
	at := &helperipc.LogPosition{Instance: "boot1", Offset: 7}
	for _, c := range []struct {
		uid, owner int
		noOwners   bool
	}{{1001, 1001, false}, {0, 0, false}, {1001, 0, true}} {
		d.NoOwners = c.noOwners
		got := make(chan helperipc.Response, 1)
		go func() {
			got <- d.DoAs(c.uid, helperipc.Request{Op: helperipc.OpLogs, Name: "demo", Lines: 5, Owner: 1, Policy: "x", Follow: at})
		}()
		select {
		case r := <-got:
			if r.Error != "" || r.Log != "hello\n" {
				t.Fatalf("got %+v", r)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("following a log waits for the lock")
		}
		// The helper compares the owner with that of the boot.
		if want := (helperipc.Request{Op: helperipc.OpLogs, Name: "demo", Owner: c.owner, Follow: at}); !reflect.DeepEqual(h.last, want) {
			t.Fatalf("helper got %+v", h.last)
		}
	}
}

func TestForwardGoesToRouterNotHelper(t *testing.T) {
	d, h := newD()
	var gotName string
	var gotPort int
	d.Forward = func(c net.Conn, name, expected string, port int, probe, login bool, reply func(string) error) {
		gotName, gotPort = name, port
		reply(proto.CodeDenied)
	}
	d.Users = &Users{Fixed: map[int]bool{os.Getuid(): true}}
	d.NoOwners = true // this test is about routing, not VM owners; root-only otherwise
	sock := filepath.Join(t.TempDir(), "d.sock")
	go d.ServeCLI(sock)
	var r helperipc.Response
	for i := 0; i < 100; i++ {
		c, err := net.Dial("unix", sock)
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		defer c.Close()
		proto.WriteMax(c, TypeRequest, helperipc.Request{Op: helperipc.OpForward, Name: "demo", Port: 8080}, helperipc.MaxFrame)
		if err := proto.ReadMax(c, TypeResponse, &r, helperipc.MaxFrame); err != nil {
			t.Fatal(err)
		}
		break
	}
	if gotName != "demo" || gotPort != 8080 || !strings.Contains(r.Error, "denied") {
		t.Fatalf("name %q port %d resp %+v", gotName, gotPort, r)
	}
	if h.last.Op == helperipc.OpForward {
		t.Error("forward reached the helper")
	}
}

func TestForwardRefusedForOtherUIDs(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root is always allowed on the CLI socket")
	}
	d, _ := newD()
	called := false
	d.Forward = func(c net.Conn, name, expected string, port int, probe, login bool, reply func(string) error) {
		called = true
	}
	d.Users = &Users{Self: -1, Fixed: map[int]bool{os.Getuid() + 1: true}}
	sock := filepath.Join(t.TempDir(), "d.sock")
	go d.ServeCLI(sock)
	var c net.Conn
	for i := 0; i < 100; i++ {
		var err error
		if c, err = net.Dial("unix", sock); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer c.Close()
	proto.WriteMax(c, TypeRequest, helperipc.Request{Op: helperipc.OpForward, Name: "demo", Port: 8080}, helperipc.MaxFrame)
	var r helperipc.Response
	if err := ReadCLIResponse(c, &r); !errors.Is(err, ErrCLIUserDenied) {
		t.Errorf("expected CLI admission denial, got %v", err)
	}
	if called {
		t.Error("forward ran for a uid not allowed to use the CLI")
	}
}

func TestListReportsHostPorts(t *testing.T) {
	d, _ := newD()
	p := strings.Replace(pol, `"network":{}`, `"network":{"listen":[{"port":2222,"from":["host"]},{"port":8080,"from":["peer"]},{"port":22,"from":["host","x"]}]}`, 1)
	if r := d.Do(helperipc.Request{Op: helperipc.OpStart, Policy: p, Image: "base"}); r.Error != "" {
		t.Fatal(r.Error)
	}
	r := d.Do(helperipc.Request{Op: helperipc.OpList})
	if len(r.VMs) != 1 || len(r.VMs[0].HostPorts) != 2 || r.VMs[0].HostPorts[0] != 22 || r.VMs[0].HostPorts[1] != 2222 {
		t.Fatalf("got %+v", r.VMs)
	}
	if r.VMs[0].Channel != "plaintext" {
		t.Errorf("channel %q", r.VMs[0].Channel)
	}
}

func TestSecureChannelChoice(t *testing.T) {
	id, err := chansec.NewIdentity("router.scuro")
	if err != nil {
		t.Fatal(err)
	}
	withSC := func(v string) string {
		return strings.Replace(pol, `"network":{}`, `"network":{"secure_channel":"`+v+`"}`, 1)
	}
	for name, c := range map[string]struct {
		id         *chansec.Identity
		policy     string
		wantSecure bool
		wantErr    bool
	}{
		"default on":             {id, pol, true, false},
		"policy opts out":        {id, withSC("off_insecure"), false, false},
		"policy requires":        {id, withSC("required"), true, false},
		"host off":               {nil, pol, false, false},
		"host off, policy needs": {nil, withSC("required"), false, true},
	} {
		d, h := newD()
		d.ID = c.id
		r := d.Do(helperipc.Request{Op: helperipc.OpStart, Policy: c.policy, Image: "base"})
		if c.wantErr {
			if r.Error == "" {
				t.Errorf("%s: started", name)
			}
			if h.last.Op == helperipc.OpStart {
				t.Errorf("%s: reached the helper", name)
			}
			continue
		}
		if r.Error != "" {
			t.Errorf("%s: %s", name, r.Error)
			continue
		}
		v, _ := d.VMs.ByName("demo")
		if v.Secure != c.wantSecure || (h.last.TrustKey != "") != c.wantSecure {
			t.Errorf("%s: secure=%v trust_key=%q", name, v.Secure, h.last.TrustKey)
		}
		if c.wantSecure && h.last.TrustKey != chansec.EncodePin(id.Public) {
			t.Errorf("%s: helper got the wrong key", name)
		}
	}
}

func TestEndToEndRegistered(t *testing.T) {
	d, h := newD()
	if r := d.Do(helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}); r.Error != "" {
		t.Fatal(r.Error)
	}
	if v, _ := d.VMs.ByName("demo"); !v.EndToEnd {
		t.Error("default policy not registered end to end")
	}
	off := strings.Replace(strings.Replace(pol, `"demo"`, `"other"`, 1), `"network":{}`, `"network":{"end_to_end": "off_insecure"}`, 1)
	if r := d.Do(helperipc.Request{Op: helperipc.OpStart, Policy: off, Image: "base"}); r.Error != "" {
		t.Fatal(r.Error)
	}
	if v, _ := d.VMs.ByName("other"); v.EndToEnd {
		t.Error("opted-out policy registered end to end")
	}
	// A helper that did not set up end to end for a policy that wants it:
	// the VM is stopped, not registered as something it is not.
	d.Do(helperipc.Request{Op: helperipc.OpStop, Name: "demo"})
	h.liar = true
	if r := d.Do(helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}); r.Error == "" {
		t.Error("registered a VM the helper started without end to end")
	}
	if _, ok := d.VMs.ByName("demo"); ok || h.last.Op != helperipc.OpStop {
		t.Error("mismatched VM left running or registered")
	}
}

func TestApplyNetworkOnly(t *testing.T) {
	d, h := newD()
	calls := 0
	d.Revalidate = func() int { calls++; return 3 }
	if r := d.Do(helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}); r.Error != "" {
		t.Fatal(r.Error)
	}
	h.last = helperipc.Request{}
	apply := func(p string) helperipc.Response {
		return d.Do(helperipc.Request{Op: helperipc.OpApply, Policy: p})
	}
	withNet := func(n string) string { return strings.Replace(pol, `"network":{}`, `"network":`+n, 1) }

	r := apply(withNet(`{"egress":[{"host":"example.com","ports":[443],"access":"full"}],"listen":[{"port":2222,"from":["host"]}]}`))
	if r.Error != "" {
		t.Fatal(r.Error)
	}
	for _, want := range []string{"+ egress to example.com:443", "+ listen on 2222 for host", "closed 3"} {
		if !strings.Contains(r.Log, want) {
			t.Errorf("summary lacks %q:\n%s", want, r.Log)
		}
	}
	v, _ := d.VMs.ByName("demo")
	if len(v.Pol().Network.Egress) != 1 || calls != 1 {
		t.Errorf("not applied: %+v, revalidate calls %d", v.Pol().Network, calls)
	}
	if h.last.Op != "" {
		t.Errorf("apply reached the helper: %+v", h.last)
	}
	// ps reports the ports the live policy opens to the host.
	if l := d.Do(helperipc.Request{Op: helperipc.OpList}); len(l.VMs) != 1 || len(l.VMs[0].HostPorts) != 1 {
		t.Errorf("list: %+v", l.VMs)
	}

	for name, p := range map[string]string{
		"more memory":    strings.Replace(pol, `"memory_mib":64`, `"memory_mib":128`, 1),
		"gpu":            strings.Replace(pol, `{"mode":"none"}`, `{"mode":"vfio","devices":["0000:01:00.0"]}`, 1),
		"secure channel": withNet(`{"secure_channel":"off_insecure"}`),
		"end to end":     withNet(`{"end_to_end":"off_insecure"}`),
		"secrets":        withNet(`{"secrets":[{"name":"gh","env":"T","hosts":["a.example.com"],"header":"X-Key"}]}`),
		"not running":    strings.Replace(pol, `"name":"demo"`, `"name":"other"`, 1),
		"bad policy":     `{"version":1}`,
	} {
		r := apply(p)
		if r.Error == "" {
			t.Errorf("%s: applied", name)
		}
		if name == "more memory" && (r.Apply == nil || !r.Apply.RequiresStop) {
			t.Errorf("%s: missing stopped-apply guidance: %+v", name, r)
		}
	}
	if v.Pol().Resources.MemoryMiB != 64 || len(v.Pol().Network.Egress) != 1 {
		t.Error("a refused apply changed the policy")
	}
	if r := apply(withNet(`{"egress":[{"host":"example.com","ports":[443],"access":"full"}],"listen":[{"port":2222,"from":["host"]}]}`)); !strings.Contains(r.Log, "no changes") {
		t.Errorf("same rules: %q %q", r.Log, r.Error)
	}
}

func TestOwnersGateStopLogsApplyForward(t *testing.T) {
	d, h := newD()
	const alice, bob = 1001, 1002
	if r := d.DoAs(alice, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}); r.Error != "" {
		t.Fatal(r.Error)
	}
	withNet := strings.Replace(pol, `"network":{}`, `"network":{"egress":[{"host":"example.com","ports":[443],"access":"full"}]}`, 1)
	denied := map[string]helperipc.Request{
		"stop":   {Op: helperipc.OpStop, Name: "demo"},
		"logs":   {Op: helperipc.OpLogs, Name: "demo", Lines: 5},
		"follow": {Op: helperipc.OpLogs, Name: "demo", Follow: &helperipc.LogPosition{}},
		"apply":  {Op: helperipc.OpApply, Policy: withNet},
	}
	for name, req := range denied {
		r := d.DoAs(bob, req)
		if r.Error == "" || !strings.Contains(r.Error, "only its owner or root") {
			t.Errorf("%s by a non-owner: %q", name, r.Error)
		}
	}
	if _, ok := d.VMs.ByName("demo"); !ok {
		t.Fatal("a refused stop unregistered the VM")
	}
	if v, _ := d.VMs.ByName("demo"); len(v.Pol().Network.Egress) != 0 {
		t.Fatal("a refused apply changed the policy")
	}
	// The owner and root may.
	if r := d.DoAs(alice, helperipc.Request{Op: helperipc.OpApply, Policy: withNet}); r.Error != "" {
		t.Errorf("owner apply: %s", r.Error)
	}
	for _, follow := range []*helperipc.LogPosition{nil, {}} {
		if r := d.DoAs(alice, helperipc.Request{Op: helperipc.OpLogs, Name: "demo", Follow: follow}); r.Error != "" || h.last.Owner != alice {
			t.Errorf("owner logs: %s, helper got %+v", r.Error, h.last)
		}
	}
	if r := d.DoAs(0, helperipc.Request{Op: helperipc.OpLogs, Name: "demo"}); r.Error != "" {
		t.Errorf("root logs: %s", r.Error)
	}
	// ps shows the owner to everyone.
	if l := d.DoAs(bob, helperipc.Request{Op: helperipc.OpList}); len(l.VMs) != 1 || l.VMs[0].Owner == "" {
		t.Errorf("list owner: %+v", l.VMs)
	}
	// A VM this daemon did not start has no owner: root only.
	if r := d.DoAs(alice, helperipc.Request{Op: helperipc.OpStop, Name: "ghost"}); !strings.Contains(r.Error, "only root") {
		t.Errorf("unknown VM: %q", r.Error)
	}
	// Opt-out.
	d.NoOwners = true
	if r := d.DoAs(bob, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}); r.Error != "" {
		t.Errorf("-insecure-no-vm-owners: %s", r.Error)
	}
}

func TestAddHealth(t *testing.T) {
	d := &Daemon{Stats: func(name string) (*helperipc.VMStats, error) {
		switch name {
		case "good":
			return &helperipc.VMStats{CPUPercent: 7, MemTotalMiB: 100}, nil
		case "invalid":
			return nil, errors.New("invalid identity")
		}
		return nil, errors.New("timeout")
	}}
	now := time.Unix(10000, 0)
	vms := []helperipc.VMInfo{
		{Name: "good", Started: 9990},
		{Name: "invalid", Started: 1},
		{Name: "young", Started: 9990},
		{Name: "stuck", Started: 100},
		{Name: "paused", State: helperipc.StatePaused, Started: 100},
	}
	d.addHealth(vms, now)
	want := map[string]string{"good": "ok", "invalid": "no-reply", "young": "starting", "stuck": "no-reply", "paused": ""}
	for _, v := range vms {
		if v.Health != want[v.Name] {
			t.Errorf("%s: health %q, want %q", v.Name, v.Health, want[v.Name])
		}
	}
	if vms[0].Stats == nil || vms[1].Stats != nil {
		t.Error("stats attached wrongly")
	}
	(&Daemon{}).addHealth(vms, now) // no Stats func: no-op, no panic
}

// Edits that change only how traffic is treated (read-only access, bandwidth,
// byte budget, inspection rate) are live changes: the router reads the live
// policy for every decision. They must apply, report what changed, and never
// be answered with "no changes".
func TestApplyAccessAndLimitOnlyEdits(t *testing.T) {
	d, _ := newD()
	if r := d.Do(helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}); r.Error != "" {
		t.Fatal(r.Error)
	}
	withNet := func(n string) string { return strings.Replace(pol, `"network":{}`, `"network":`+n, 1) }
	apply := func(n string) helperipc.Response {
		return d.Do(helperipc.Request{Op: helperipc.OpApply, Policy: withNet(n)})
	}
	v, _ := d.VMs.ByName("demo")

	base := `{"egress":[{"host":"example.com","ports":[443],"access":"full"}]`
	steps := []struct{ name, net, want string }{
		{"add rule", base + `}`, "+ egress to example.com:443"},
		{"access mode only", `{"egress":[{"host":"example.com","ports":[443],"access":"read_only"}]}`, "(read-only)"},
		{"full Internet", `{"egress":[{"host":"*","ports":[443],"access":"full"}]}`, "~ Full Internet. This VM can send data to any site"},
		{"bandwidth only", base + `,"bandwidth":{"up_mbit":5}}`, "~ bandwidth up 5 Mbit/s, down unlimited"},
		{"byte budget only", base + `,"bandwidth":{"up_mbit":5},"byte_budget":{"upload_mib":10,"period":"hour"}}`, "~ byte budget up 10 MiB, down unlimited per hour"},
		{"inspection rate only", base + `,"bandwidth":{"up_mbit":5},"byte_budget":{"upload_mib":10,"period":"hour"},"inspect_requests_per_minute":30}`, "inspected requests 30/minute"},
	}
	for _, s := range steps {
		before := v.Pol().Hash()
		r := apply(s.net)
		if r.Error != "" {
			t.Fatalf("%s: %s", s.name, r.Error)
		}
		if strings.Contains(r.Log, "no changes") || r.Apply == nil || !r.Apply.Live || len(r.Apply.Changes) == 0 {
			t.Fatalf("%s: not applied: %q %+v", s.name, r.Log, r.Apply)
		}
		if !strings.Contains(r.Log, s.want) {
			t.Errorf("%s: summary lacks %q:\n%s", s.name, s.want, r.Log)
		}
		if v.Pol().Hash() == before || r.Apply.Hash != v.Pol().Hash() {
			t.Errorf("%s: the live policy did not change, or the reported hash is not the live one", s.name)
		}
	}
	if bw := v.Pol().Network.Bandwidth; bw == nil || bw.UpMbit != 5 {
		t.Errorf("bandwidth not live: %+v", bw)
	}
	// The same rules again: nothing to do, and said so with the hash.
	last := steps[len(steps)-1].net
	if r := apply(last); r.Apply == nil || len(r.Apply.Changes) != 0 || !strings.Contains(r.Log, "no changes") {
		t.Errorf("repeat: %q %+v", r.Log, r.Apply)
	}
	// A change of another rule does not repeat the note on full Internet, and
	// giving it back needs no question.
	star := `{"host":"*","ports":[443],"access":"full"}`
	apply(`{"egress":[` + star + `]}`)
	if r := apply(`{"egress":[` + star + `,{"host":"example.com","ports":[80],"access":"full"}]}`); r.Error != "" || strings.Contains(r.Log, "Full Internet") {
		t.Errorf("a second rule: %q %s", r.Log, r.Error)
	}
	if r := apply(`{"egress":[{"host":"example.com","ports":[80],"access":"full"}]}`); r.Apply == nil || !r.Apply.OnlyRemoves || strings.Contains(r.Log, "Full Internet") {
		t.Errorf("full Internet taken back: %q %+v", r.Log, r.Apply)
	}
	apply(last)
	// Removing a cap is a change too.
	if r := apply(base + `}`); r.Error != "" || !strings.Contains(r.Log, "~ bandwidth no cap") || !strings.Contains(r.Log, "~ byte budget no cap") {
		t.Errorf("removing caps: %q %s", r.Log, r.Error)
	}
}

// The reply to a start carries what `scuro ps` would show, so the command can
// say which protections applied and which the policy switched off.
func TestStartReplyNamesProtections(t *testing.T) {
	d, _ := newD()
	p := strings.Replace(pol, `"min_tier":"native"`, `"min_tier":"native","disk_verify":"off_insecure","rollback_protection":"off_insecure"`, 1)
	// Forgotten on stop, so the second start below is a new VM again.
	r := d.Do(helperipc.Request{Op: helperipc.OpStart, Policy: p, Image: "base", Forget: true})
	if r.Error != "" || len(r.VMs) != 1 {
		t.Fatalf("start: %+v", r)
	}
	v := r.VMs[0]
	if v.Channel != "plaintext" {
		t.Errorf("channel = %q, want plaintext (this daemon has no identity)", v.Channel)
	}
	if len(v.ChecksOff) != 2 || v.ChecksOff[0] != helperipc.CheckDiskHash || v.ChecksOff[1] != helperipc.CheckRollback {
		t.Errorf("checks off = %v", v.ChecksOff)
	}
	r = d.Do(helperipc.Request{Op: helperipc.OpStop, Name: "demo"})
	r = d.Do(helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"})
	if r.Error != "" || len(r.VMs) != 1 || len(r.VMs[0].ChecksOff) != 0 {
		t.Errorf("default policy: %+v", r)
	}
}

func TestPeerOps(t *testing.T) {
	d, _ := newD()
	r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpPeerIdentity})
	if r.Error != "" || r.PeerIdentity == nil || len(r.PeerIdentity.Public) != 32 || len(r.PeerIdentity.Cert) != 0 {
		t.Fatalf("identity: %+v", r)
	}
	if r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpPeerIdentity, Name: "x"}); r.Error == "" {
		t.Error("identity accepted extra fields")
	}
	// The signing op is the daemon's to use, not the CLI's.
	if r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpPeerSign, SignMsg: []byte("x")}); r.Error == "" {
		t.Error("a CLI request reached peer-sign")
	}
	if r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpPeerPing, Name: "lab"}); r.Error == "" {
		t.Error("ping worked with peers off")
	}
	d.PeerPing = func(_ context.Context, name string) (string, error) { return "host-of-" + name, nil }
	if r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpPeerPing, Name: "lab"}); r.Error != "" || r.Log != "host-of-lab" {
		t.Fatalf("ping: %+v", r)
	}
	if r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpPeerPing}); r.Error == "" {
		t.Error("ping accepted no name")
	}
}

func TestPeerSSHKeyOp(t *testing.T) {
	d, h := newD()
	if r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpPeerSSHKey}); r.Error == "" {
		t.Error("ssh key served with peers off")
	}
	d.PeerSSHKey = func() (string, error) { return "ssh-ed25519 AAAA", nil }
	if r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpPeerSSHKey}); r.Error != "" || r.PeerSSHKey != "ssh-ed25519 AAAA" {
		t.Fatalf("ssh key: %+v", r)
	}
	if r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpPeerSSHKey, Name: "x"}); r.Error == "" {
		t.Error("ssh key accepted extra fields")
	}
	if h.last.Op == helperipc.OpPeerSSHKey {
		t.Error("the ssh key request reached the helper")
	}
}

func TestPeerBridgeServesAfterOneReply(t *testing.T) {
	d, h := newD()
	d.Users = &Users{Fixed: map[int]bool{os.Getuid(): true}}
	d.NoOwners = true
	got := make(chan string, 1)
	d.PeerBridge = func(c net.Conn) error {
		buf := make([]byte, 5)
		if _, err := io.ReadFull(c, buf); err != nil {
			return err
		}
		got <- string(buf)
		_, err := c.Write([]byte("pong\n"))
		return err
	}
	sock := filepath.Join(t.TempDir(), "d.sock")
	go d.ServeCLI(sock)
	var c net.Conn
	for i := 0; i < 100; i++ {
		var err error
		if c, err = net.Dial("unix", sock); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if c == nil {
		t.Fatal("no socket")
	}
	defer c.Close()
	proto.WriteMax(c, TypeRequest, helperipc.Request{Op: helperipc.OpPeerBridge}, helperipc.MaxFrame)
	var r helperipc.Response
	if err := proto.ReadMax(c, TypeResponse, &r, helperipc.MaxFrame); err != nil || r.Error != "" {
		t.Fatalf("reply %+v, %v", r, err)
	}
	c.Write([]byte("ping\n"))
	if s := <-got; s != "ping\n" {
		t.Fatalf("bridge read %q", s)
	}
	b := make([]byte, 5)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "pong\n" {
		t.Fatalf("bridge wrote %q, %v", b, err)
	}
	if h.last.Op == helperipc.OpPeerBridge {
		t.Error("the bridge request reached the helper")
	}
}

func TestPeerBridgeOffByDefault(t *testing.T) {
	d, _ := newD()
	d.Users = &Users{Fixed: map[int]bool{os.Getuid(): true}}
	d.NoOwners = true
	sock := filepath.Join(t.TempDir(), "d.sock")
	go d.ServeCLI(sock)
	var c net.Conn
	for i := 0; i < 100; i++ {
		var err error
		if c, err = net.Dial("unix", sock); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if c == nil {
		t.Fatal("no socket")
	}
	defer c.Close()
	proto.WriteMax(c, TypeRequest, helperipc.Request{Op: helperipc.OpPeerBridge}, helperipc.MaxFrame)
	var r helperipc.Response
	if err := proto.ReadMax(c, TypeResponse, &r, helperipc.MaxFrame); err != nil || !strings.Contains(r.Error, "not enabled") {
		t.Fatalf("reply %+v, %v", r, err)
	}
}

// The helper signs statements about VMs and issues certificates for other
// hosts' VMs for the router only; a CLI user cannot ask the daemon for either.
func TestEndorseAndCrossOpsNotForCLI(t *testing.T) {
	d, h := newD()
	d.PeerPing = func(context.Context, string) (string, error) { return "", nil }
	for _, op := range []string{helperipc.OpPeerEndorse, helperipc.OpPeerCross} {
		r := d.DoAs(1000, helperipc.Request{Op: op, Name: "app", Endorsement: &helperipc.Endorsement{Name: "app"}})
		if r.Error == "" || len(r.Cross) != 0 || r.Endorsement != nil {
			t.Errorf("%s reached through the CLI: %+v", op, r)
		}
		if h.last.Op == op {
			t.Errorf("%s was passed on to the helper", op)
		}
	}
}
