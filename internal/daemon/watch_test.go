package daemon

import (
	"errors"
	"fmt"
	"net"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/proto"
	"scuro/internal/router"
)

// watching is a reader of a status stream in a synctest bubble.
type watching struct {
	t *testing.T
	c net.Conn
}

func openStream(t *testing.T, d *Daemon, uid int, req helperipc.Request) (*watching, helperipc.Response) {
	t.Helper()
	here, there := net.Pipe()
	t.Cleanup(func() { here.Close() })
	go func() {
		defer there.Close()
		d.watch(there, uid, req)
	}()
	var resp helperipc.Response
	if err := proto.ReadMax(here, TypeResponse, &resp, helperipc.MaxFrame); err != nil {
		t.Fatal(err)
	}
	return &watching{t, here}, resp
}

func watchVM(t *testing.T, d *Daemon, name string) *watching {
	t.Helper()
	w, resp := openStream(t, d, 1000, helperipc.Request{Op: helperipc.OpWatch, Name: name})
	must(t, resp)
	return w
}

func (w *watching) next() helperipc.WatchRecord {
	w.t.Helper()
	w.c.SetReadDeadline(time.Now().Add(time.Minute))
	var r helperipc.WatchRecord
	if err := proto.ReadMax(w.c, TypeWatch, &r, helperipc.MaxFrame); err != nil {
		w.t.Fatal(err)
	}
	return r
}

// until reads records until one is what the test waits for.
func (w *watching) until(what string, ok func(helperipc.WatchRecord) bool) helperipc.WatchRecord {
	w.t.Helper()
	for range 200 {
		r := w.next()
		if ok(r) {
			return r
		}
		if r.Record == helperipc.WatchEnded {
			w.t.Fatalf("the stream ended before: %s", what)
		}
	}
	w.t.Fatalf("no record: %s", what)
	return helperipc.WatchRecord{}
}

// guestStats counts the questions to the guest.
func guestStats(d *Daemon) *atomic.Int32 {
	asked := &atomic.Int32{}
	d.Stats = func(string) (*helperipc.VMStats, error) {
		asked.Add(1)
		return &helperipc.VMStats{CPUPercent: 30, MemUsedMiB: 100, MemTotalMiB: 480, ExecReady: new(true)}, nil
	}
	return asked
}

// pipes is a listener whose connections come from the test.
type pipes chan net.Conn

func (p pipes) Accept() (net.Conn, error) {
	c, ok := <-p
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}
func (p pipes) Close() error   { return nil }
func (p pipes) Addr() net.Addr { return &net.UnixAddr{} }

// guestNetwork lets a test ask the router for sites, as the guest of name.
func guestNetwork(t *testing.T, d *Daemon, name string) func(hosts ...string) {
	v, _ := d.VMs.ByName(name)
	v.Secure = false
	l := make(pipes)
	rt := router.New(d.VMs, d.Log)
	go rt.Serve(l, func(net.Conn) (uint32, bool) { return v.CID, true })
	t.Cleanup(func() { close(l) })
	return func(hosts ...string) {
		t.Helper()
		for _, h := range hosts {
			here, there := net.Pipe()
			l <- there
			if err := proto.Write(here, proto.TypeConnectRequest, proto.ConnectRequest{Host: h, Port: 443}); err != nil {
				t.Fatal(err)
			}
			var r proto.ConnectReply
			if err := proto.Read(here, proto.TypeConnectReply, &r); err != nil {
				t.Fatal(err)
			}
			here.Close()
		}
	}
}

func TestWatchShowsOneBoot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, h := newControlLife(t)
		asked := guestStats(d)
		instance := startNamed(t, d, 1000, "web")
		v, _ := d.VMs.ByName("web")
		w := watchVM(t, d, "web")
		first := w.next()
		if first.Record != helperipc.WatchSnapshot || first.Seq != 1 || first.Name != "web" || first.Instance != instance || first.At.IsZero() || first.End != nil {
			t.Fatalf("%+v", first)
		}
		if first.VM == nil || first.Resources == nil || first.Network == nil || first.Budget == nil || first.Controls == nil {
			t.Fatalf("a part is missing: %+v", first)
		}
		if vm := first.VM; vm.State != helperipc.StateRunning || vm.Health != helperipc.HealthOK || vm.Label != "web" || vm.Reason != "" {
			t.Errorf("%+v", vm)
		}
		used := first.Resources.Used
		if used == nil || *used.CPUPercent != 30 || used.MemoryMiB != 100 || used.MemoryTotalMiB != 480 || used.IntervalMS != 0 || first.Resources.Allocated.MemoryMiB != v.Pol().Resources.MemoryMiB {
			t.Errorf("%+v", first.Resources)
		}
		if n := first.Network; n.Epoch != v.Activity().Epoch || n.Entries == nil || n.Refused == nil || n.Destinations != 0 {
			t.Errorf("%+v", n)
		}
		if c := first.Controls; !slices.Equal(c.Actions, []string{"stop", "pause", "network_block"}) || c.NetworkBlocks == nil || c.PolicyHash != v.Pol().Hash() || c.SavedPolicyHash != c.PolicyHash {
			t.Errorf("%+v", c)
		}
		if first.Budget.Limited || first.Budget.Counters == nil {
			t.Errorf("%+v", first.Budget)
		}
		// Only what changes comes again.
		second := w.next()
		if second.Record != helperipc.WatchUpdate || second.Seq != 2 || second.VM != nil || second.Network != nil || second.Budget != nil || second.Controls != nil ||
			second.Resources == nil || second.Resources.Used.IntervalMS < 1000 || second.Resources.Used.IntervalMS > 1300 {
			t.Errorf("%+v", second)
		}

		// A block shows at the next look, not after a second.
		before := time.Now()
		must(t, changeVMNetwork(d, 1000, "web", "", true))
		r := w.until("the block", func(r helperipc.WatchRecord) bool { return r.Controls != nil })
		if late := time.Since(before); late > watchTick || !slices.Equal(r.Controls.NetworkBlocks, []string{"vm"}) || !slices.Contains(r.Controls.Actions, "network_restore") {
			t.Errorf("after %s: %+v", late, r.Controls)
		}
		must(t, changeVMNetwork(d, 1000, "web", "", false))

		// A paused VM does not answer, so the stream says why and only lives on.
		must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpPause, Name: "web"}))
		r = w.until("the pause", func(r helperipc.WatchRecord) bool { return r.VM != nil })
		if r.VM.State != helperipc.StatePaused || r.VM.Health != "" || r.Resources == nil || r.Resources.Used != nil || r.Resources.Reason != helperipc.WatchPaused ||
			r.Controls == nil || !slices.Contains(r.Controls.Actions, "resume") || slices.Contains(r.Controls.Actions, "pause") {
			t.Errorf("%+v %+v %+v", r.VM, r.Resources, r.Controls)
		}
		n := asked.Load()
		for range 3 {
			last := r.At
			if r = w.next(); r.Record != helperipc.WatchHeartbeat || r.VM != nil || r.Resources != nil {
				t.Fatalf("%+v", r)
			}
			if every := r.At.Sub(last); every > helperipc.WatchHeartbeatEvery || every < helperipc.WatchHeartbeatEvery-2*watchTick {
				t.Errorf("a heartbeat after %s", every)
			}
		}
		if asked.Load() != n {
			t.Error("the guest of a paused VM was asked")
		}
		must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpResume, Name: "web"}))
		r = w.until("the new sample", func(r helperipc.WatchRecord) bool { return r.Resources != nil && r.Resources.Used != nil })
		if r.Resources.Used.IntervalMS != 0 {
			t.Errorf("the pause is in the interval: %+v", r.Resources.Used)
		}

		// The end names the next boot, which is another stream.
		h.exit("web")
		d.VMs.Remove("web")
		again := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStartSaved, Name: "web"})).VMs[0].Instance
		r = w.until("the end", func(r helperipc.WatchRecord) bool { return r.End != nil })
		if r.Record != helperipc.WatchEnded || r.Instance != instance || *r.End != (helperipc.WatchEnd{Reason: helperipc.WatchReplaced, Instance: again}) {
			t.Errorf("%+v %+v", r, r.End)
		}
		if _, err := w.c.Read(make([]byte, 1)); err == nil {
			t.Error("there is more after the end")
		}
		w = watchVM(t, d, "web")
		must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "web", Force: true}))
		if r = w.until("the stop", func(r helperipc.WatchRecord) bool { return r.End != nil }); *r.End != (helperipc.WatchEnd{Reason: helperipc.WatchStopped}) {
			t.Errorf("%+v", r.End)
		}
	})
}

func TestWatchAccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, _ := newControlLife(t)
		instance := startNamed(t, d, 1000, "web")
		req := helperipc.Request{Op: helperipc.OpWatch, Name: "web", ExpectedInstance: instance}
		for name, c := range map[string]struct {
			uid  int
			edit func(*helperipc.Request)
			want string
		}{
			"other user":  {1001, func(*helperipc.Request) {}, "belongs to"},
			"other boot":  {1000, func(r *helperipc.Request) { r.ExpectedInstance = "OLD" }, "restarted or was replaced"},
			"extra field": {1000, func(r *helperipc.Request) { r.Lines = 3 }, "accepts only"},
			"not running": {0, func(r *helperipc.Request) { r.Name = "gone" }, "is not running"},
		} {
			r := req
			c.edit(&r)
			if _, resp := openStream(t, d, c.uid, r); !strings.Contains(resp.Error, c.want) {
				t.Errorf("%s: %q", name, resp.Error)
			}
		}
		for _, uid := range []int{0, 1000} {
			if _, resp := openStream(t, d, uid, req); resp.Error != "" {
				t.Errorf("uid %d: %s", uid, resp.Error)
			}
		}
	})
}

// A busy guest gives a few records, not one for each connection, and nothing
// is missing in the last one.
func TestWatchBusyNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, _ := newControlLife(t)
		startNamed(t, d, 1000, "web")
		connect := guestNetwork(t, d, "web")
		w := watchVM(t, d, "web")
		start := w.next().At
		go func() {
			for i := range 100 {
				connect("again.example.org", fmt.Sprintf("n%d.example.org", i))
				time.Sleep(120 * time.Millisecond) // the rate limit is 20 in a second
			}
		}()
		records := 0
		r := w.until("the last connection", func(r helperipc.WatchRecord) bool {
			records++
			return r.Network != nil && r.Network.Seq == 200
		})
		if took := r.At.Sub(start); records > int(took/watchTick)+1 {
			t.Errorf("%d records in %s", records, took)
		}
		n := r.Network
		if n.Destinations != 101 || n.Repeats != 99 || n.Dropped != 101-64 || len(n.Entries) != 64 || len(n.Refused) == 0 {
			t.Errorf("%d destinations, %d repeats, %d dropped, %d rows, %d refusals", n.Destinations, n.Repeats, n.Dropped, len(n.Entries), len(n.Refused))
		}
		if e := n.Entries[1]; e.Host != "again.example.org" || e.Count != 100 || !e.CanAllowRead {
			t.Errorf("%+v", e)
		}
		// The checks for a rule are spread over some records and then complete.
		can := 0
		for _, e := range w.untilChecked(n) {
			if e.CanAllowRead {
				can++
			}
		}
		if can != 64 {
			t.Errorf("a rule is possible for %d of 64 rows", can)
		}
		// A block takes the offer back, without a new connection.
		must(t, changeVMNetwork(d, 1000, "web", "", true))
		r = w.until("the offer goes", func(r helperipc.WatchRecord) bool { return r.Network != nil })
		if slices.ContainsFunc(r.Network.Entries, func(e helperipc.NetActivityRow) bool { return e.CanAllowRead }) {
			t.Error("a rule is offered for a blocked VM")
		}
	})
}

// untilChecked returns the rows once no more network part comes.
func (w *watching) untilChecked(n *helperipc.WatchNetwork) []helperipc.NetActivityRow {
	for {
		r := w.next()
		if r.Network == nil {
			return n.Entries
		}
		n = r.Network
	}
}

// A reader that takes nothing holds up only itself, finds the newest state when
// it goes on, and is cut off in the end.
func TestWatchSlowReader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, _ := newControlLife(t)
		asked := guestStats(d)
		startNamed(t, d, 1000, "web")
		connect := guestNetwork(t, d, "web")
		slow, fast := watchVM(t, d, "web"), watchVM(t, d, "web")
		slow.next()
		fast.next()
		go func() {
			for {
				if _, err := fast.c.Read(make([]byte, 1<<16)); err != nil {
					return
				}
			}
		}()
		begin := time.Now()
		for i := range 50 {
			connect(fmt.Sprintf("n%d.example.org", i))
			must(t, changeVMNetwork(d, 1000, "web", "", i%2 == 0))
		}
		if took := time.Since(begin); took != 0 {
			t.Errorf("the changes waited %s for a reader", took)
		}
		time.Sleep(20 * time.Second)
		if n := asked.Load(); n > 25 {
			t.Errorf("the guest was asked %d times in 20 s for 2 readers", n)
		}
		stuck := slow.next() // made when the reader stopped
		now := slow.next()
		network := now.Network.Destinations
		if stuck.Seq != 2 || now.Seq != 3 || time.Since(now.At) > watchTick {
			t.Errorf("records %d and %d, the last one %s old", stuck.Seq, now.Seq, time.Since(now.At))
		}
		for now.Resources == nil || time.Since(now.Resources.Used.SampledAt) > watchSample {
			if now = slow.next(); time.Since(begin) > 23*time.Second {
				t.Fatal("the use of the guest stays old")
			}
		}
		if r, _ := openStream(t, d, 1000, helperipc.Request{Op: helperipc.OpWatch, Name: "web"}); r.next().Network.Destinations != network {
			t.Errorf("the slow reader has %d destinations", network)
		}
		time.Sleep(watchStall + 2*watchSample) // the next record is due after one sample
		slow.c.SetReadDeadline(time.Now().Add(time.Second))
		var r helperipc.WatchRecord
		if err := proto.ReadMax(slow.c, TypeWatch, &r, helperipc.MaxFrame); err == nil {
			t.Errorf("the stream goes on: %+v", r)
		}
	})
}

// The stream of an idle VM ends with its reader, and nothing of it stays.
func TestWatchReaderGoes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, _ := newControlLife(t)
		startNamed(t, d, 1000, "web")
		here, there := net.Pipe()
		done := make(chan time.Time, 1)
		go func() {
			d.watch(there, 1000, helperipc.Request{Op: helperipc.OpWatch, Name: "web"})
			done <- time.Now()
		}()
		w := &watching{t, here}
		if err := proto.ReadMax(here, TypeResponse, &helperipc.Response{}, helperipc.MaxFrame); err != nil {
			t.Fatal(err)
		}
		w.next()
		time.Sleep(time.Second)
		here.Close()
		if at := <-done; time.Since(at) != 0 {
			t.Error("late")
		}
		if len(d.watches.guests) != 0 {
			t.Error("the stream left something")
		}
	})
}

// A guest that hangs and a helper that is away keep nothing else from the
// reader.
func TestWatchWithoutAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, h := newControlLife(t)
		var answers atomic.Bool
		d.Stats = func(string) (*helperipc.VMStats, error) {
			if !answers.Load() {
				time.Sleep(2 * time.Second)
				return nil, errors.New("timeout")
			}
			return &helperipc.VMStats{CPUPercent: -1, MemTotalMiB: 480}, nil
		}
		away := &awayHelper{lifeHelper: h}
		d.Helper = away
		startNamed(t, d, 1000, "web")
		begin := time.Now()
		w := watchVM(t, d, "web")
		r := w.next()
		if late := time.Since(begin); late > watchFirst || r.Record != helperipc.WatchSnapshot || r.Resources.Reason != helperipc.WatchWaiting || r.VM.Health != "" || r.Network == nil {
			t.Errorf("after %s: %+v %+v", late, r.VM, r.Resources)
		}
		r = w.until("no answer", func(r helperipc.WatchRecord) bool { return r.VM != nil })
		if r.VM.Health != helperipc.HealthStarting || r.Resources.Reason != helperipc.WatchStarting {
			t.Errorf("%+v %+v", r.VM, r.Resources)
		}
		answers.Store(true)
		r = w.until("an answer", func(r helperipc.WatchRecord) bool { return r.Resources != nil })
		if r.VM == nil || r.VM.Health != helperipc.HealthOK || r.Resources.Used == nil || r.Resources.Used.CPUPercent != nil {
			t.Errorf("%+v %+v", r.VM, r.Resources)
		}
		away.gone.Store(true)
		r = w.until("the helper is away", func(r helperipc.WatchRecord) bool { return r.VM != nil })
		if r.VM.State != helperipc.StateUnavailable || !strings.Contains(r.VM.Reason, "connection refused") {
			t.Errorf("%+v", r.VM)
		}
		away.gone.Store(false)
		if r = w.until("the helper is back", func(r helperipc.WatchRecord) bool { return r.VM != nil }); r.VM.State != helperipc.StateRunning || r.VM.Reason != "" {
			t.Errorf("%+v", r.VM)
		}
	})
}

type awayHelper struct {
	*lifeHelper
	gone atomic.Bool
}

func (h *awayHelper) Do(req helperipc.Request) (*helperipc.Response, error) {
	if h.gone.Load() {
		return nil, errors.New("dial unix: connection refused")
	}
	return h.lifeHelper.Do(req)
}

// A stop takes as long as the guest needs. The stream says so and does not
// wait for it, and neither does it wait for the lock of a slow start.
func TestWatchDuringAStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, h := newControlLife(t)
		d.Shutdown = func(name string) error {
			go func() { time.Sleep(3 * time.Second); h.exit(name) }()
			return nil
		}
		startNamed(t, d, 1000, "web")
		w := watchVM(t, d, "web")
		w.next()
		d.mu.Lock()
		time.Sleep(time.Second)
		if r := w.next(); r.Record != helperipc.WatchHeartbeat {
			t.Errorf("%+v", r)
		}
		d.mu.Unlock()
		stopped := make(chan helperipc.Response, 1)
		go func() { stopped <- d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "web"}) }()
		r := w.next()
		if r.VM == nil || r.VM.State != helperipc.StateStopping || r.Controls == nil || len(r.Controls.Actions) != 0 {
			t.Errorf("%+v %+v", r.VM, r.Controls)
		}
		if r = w.next(); r.End == nil || r.End.Reason != helperipc.WatchStopped {
			t.Errorf("%+v", r)
		}
		must(t, <-stopped)
	})
}

func TestBudgetState(t *testing.T) {
	now := time.Date(2026, 1, 1, 10, 20, 0, 0, time.UTC)
	const mib = 1 << 20
	day := &policy.ByteBudget{UploadMiB: 100, DownloadMiB: 500, Period: policy.BudgetDay}
	midnight := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	got := budgetState(day, []router.BudgetUse{{Up: 90 * mib, Down: 7}}, true, now)
	want := &helperipc.WatchBudget{Limited: true, State: "near", Period: "day", ResetsAt: &midnight, Counters: []helperipc.WatchCounter{
		{Scope: "vm", Direction: "upload", UsedBytes: new(uint64(90 * mib)), LimitBytes: 100 * mib},
		{Scope: "vm", Direction: "download", UsedBytes: new(uint64(7)), LimitBytes: 500 * mib}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
	// What is not known is never zero.
	got = budgetState(day, nil, false, now)
	if got.State != "unknown" || len(got.Counters) != 2 || got.Counters[0].UsedBytes != nil || got.Counters[0].LimitBytes != 100*mib {
		t.Errorf("%+v", got)
	}
	// Before the first byte the use is zero, and a budget for a run has no end.
	got = budgetState(&policy.ByteBudget{DownloadMiB: 5}, nil, true, now)
	if got.State != "ok" || got.Period != "run" || got.ResetsAt != nil || len(got.Counters) != 1 || *got.Counters[0].UsedBytes != 0 {
		t.Errorf("%+v", got)
	}
	var use []router.BudgetUse
	for i := range policy.MaxEgressRules {
		use = append(use, router.BudgetUse{Key: fmt.Sprintf("host:%d%s", i, strings.Repeat("x", 240)), Up: 1, Down: uint64(policy.MaxEgressRules - i)})
	}
	use[200].Up = 200 * mib
	day.PerDestination = true
	got = budgetState(day, use, true, now)
	if len(got.Counters) != 2*watchScopes || got.More != policy.MaxEgressRules-watchScopes || got.State != "spent" {
		t.Errorf("%d counters, %d more, %s", len(got.Counters), got.More, got.State)
	}
}
