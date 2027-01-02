package daemon

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"reflect"
	"slices"
	"sync"
	"time"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/proto"
	"scuro/internal/router"
)

// TypeWatch is a frame of OpWatch with one helperipc.WatchRecord.
const TypeWatch proto.Type = 0x52

// How a stream of OpWatch keeps its time. It sends at most one record for each
// watchTick, whatever the VM does.
const (
	watchTick = 250 * time.Millisecond
	// watchSample is the time between two looks at the VM list and the guest.
	// A guest measures its CPUs over a second or more and repeats the last
	// value when it is asked again before that.
	watchSample = 5 * watchTick
	// watchFirst is how long the first record waits for the guest. One that
	// starts or hangs must not keep the rest from the reader.
	watchFirst = 500 * time.Millisecond
	// watchStall is how long a reader may take nothing before it is cut off.
	// Only its own stream waits for it.
	watchStall = 30 * time.Second
)

// Limits on what one record costs, whatever the guest and the policy are.
const (
	watchScopes = 64 // budgets of destinations
	watchChecks = 16 // new destinations to check for a possible rule in one tick
	// watchBuffer is how much can wait in the socket of a slow reader, so that
	// it does not get many old records.
	watchBuffer = 16 << 10
)

// watch answers OpWatch: it sends the status of one boot of a VM until the boot
// ends or the reader goes. There is no queue. When a record is due, it is made
// from the state of that moment, so a slow reader gets fewer records and never
// old ones, and nothing else in the daemon waits for it.
func (d *Daemon) watch(c net.Conn, uid int, req helperipc.Request) {
	respond := func(err error) error {
		var resp helperipc.Response
		if err != nil {
			resp.Error = err.Error()
		}
		c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		return proto.WriteMax(c, TypeResponse, resp, helperipc.MaxFrame)
	}
	if !reflect.DeepEqual(req, helperipc.Request{Op: req.Op, Name: req.Name, ExpectedInstance: req.ExpectedInstance}) {
		respond(errors.New("daemon: watch accepts only a VM and its instance"))
		return
	}
	v, err := d.watched(uid, req.Name, req.ExpectedInstance)
	if respond(err) != nil || err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	if u, ok := c.(*net.UnixConn); ok {
		u.SetWriteBuffer(watchBuffer)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		// The reader sends nothing more. This returns when it goes, also when
		// the VM is idle and there is nothing to write.
		c.Read(make([]byte, 1))
		cancel()
	}()
	w := &watcher{d: d, uid: uid, vm: v, send: func(r *helperipc.WatchRecord) error {
		c.SetWriteDeadline(time.Now().Add(watchStall))
		return proto.WriteMax(c, TypeWatch, r, helperipc.MaxFrame)
	}}
	if err := w.run(ctx); err != nil && ctx.Err() == nil {
		d.Log.Warn("a status stream ended early", "name", v.Name, "uid", uid, "err", err)
	}
}

// watched is the running VM name for a reader with the rights of uid.
func (d *Daemon) watched(uid int, name, expected string) (*router.VM, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.canManage(uid, name); err != nil {
		return nil, err
	}
	instance, err := d.streamInstance(name)
	if err != nil && !errors.Is(err, errNotRunning) {
		return nil, err
	}
	v, ok := d.VMs.ByName(name)
	if err != nil || instance == "" || !ok || v.Pol() == nil {
		return nil, fmt.Errorf("%s is not running. Only a running VM has a status stream", name)
	}
	if expected != "" && expected != instance {
		return nil, fmt.Errorf("%s has restarted or was replaced since instance %s", name, expected)
	}
	return v, nil
}

// watcher is one stream.
type watcher struct {
	d    *Daemon
	uid  int
	vm   *router.VM
	send func(*helperipc.WatchRecord) error

	seq    uint64
	sent   time.Time             // the last record
	last   helperipc.WatchRecord // the last of each part that was sent
	info   helperipc.VMInfo      // the row of the VM in the list
	lost   error                 // why there is no newer row
	stats  *helperipc.VMStats    // the last answer of the guest
	failed bool                  // the guest did not give the last answer
	used   *helperipc.WatchUsed
	net    watchedNet
	hashes [2]policyHash
}

type (
	listing struct {
		vms []helperipc.VMInfo
		err error
	}
	answer struct {
		stats *helperipc.VMStats
		at    time.Time
		err   error
	}
)

// run sends the records until the boot ends (nil), the reader goes or ctx ends.
func (w *watcher) run(ctx context.Context) error {
	lists, answers := make(chan listing, 1), make(chan answer, 1)
	var next time.Time // for the next look at the list and the guest
	looking := false   // a question to the helper is open
	askList := func() {
		looking, next = true, time.Now().Add(watchSample-watchTick/2)
		go func() {
			vms, err := w.d.watches.list(w.d.Helper)
			lists <- listing{vms, err}
		}()
	}
	guest, leave := w.d.watches.guest(w.vm.Instance)
	defer leave()
	asking := false // a question to the guest is open
	askGuest := func() {
		if asking || w.d.Stats == nil || w.info.NoAgent || w.vm.NoAgent || w.info.State != helperipc.StateRunning {
			return
		}
		asking = true
		go func() {
			s, at, err := guest.get(watchSample-watchTick, func() (*helperipc.VMStats, error) { return w.d.Stats(w.vm.Name) })
			if now, ok := w.d.VMs.ByName(w.vm.Name); err == nil && (!ok || now != w.vm) {
				s, err = nil, errors.New("another VM has the name now")
			}
			answers <- answer{s, at, err}
		}()
	}
	tick := time.NewTicker(watchTick)
	defer tick.Stop()
	wait := time.NewTimer(watchFirst)
	defer wait.Stop()
	askList()
	for listed, waited := false, false; ; {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case l := <-lists:
			end := w.row(l)
			if end != nil {
				return w.write(&helperipc.WatchRecord{Record: helperipc.WatchEnded, End: end})
			}
			listed, looking = true, false
			askGuest()
		case a := <-answers:
			asking = false
			w.answered(a)
		case <-wait.C:
			waited = true
		case <-tick.C:
			if !looking && (!time.Now().Before(next) || w.ending()) {
				askList()
			}
		}
		if w.seq == 0 {
			// The first record has every part, so it waits for the first look.
			if !listed || asking && !waited {
				continue
			}
			if err := w.update(helperipc.WatchSnapshot); err != nil {
				return err
			}
			continue
		}
		if time.Since(w.sent) >= watchTick {
			if err := w.update(helperipc.WatchUpdate); err != nil {
				return err
			}
		}
	}
}

// row takes the row of the VM from a new list, or says why the stream ends.
func (w *watcher) row(l listing) *helperipc.WatchEnd {
	if w.lost = l.err; l.err != nil {
		return nil
	}
	now := ""
	for _, v := range l.vms {
		if v.Instance == w.vm.Instance {
			rows := []helperipc.VMInfo{v}
			w.d.VMs.annotate(rows, w.d.NoInspect)
			w.d.addLabels(w.uid, rows)
			w.info = rows[0]
			w.info.State = cmp.Or(w.info.State, helperipc.StateRunning)
			if w.info.State != helperipc.StateRunning {
				w.stats, w.used, w.failed = nil, nil, false
			}
			return nil
		}
		if v.Name == w.vm.Name {
			now = v.Instance
		}
	}
	if now != "" {
		return &helperipc.WatchEnd{Reason: helperipc.WatchReplaced, Instance: now}
	}
	return &helperipc.WatchEnd{Reason: helperipc.WatchStopped}
}

// answered takes an answer of the guest.
func (w *watcher) answered(a answer) {
	if w.info.State != helperipc.StateRunning {
		return // from before the pause
	}
	w.failed = a.err != nil || a.stats == nil
	if w.failed {
		return
	}
	s, u := a.stats, &helperipc.WatchUsed{SampledAt: a.at.UTC(), MemoryMiB: a.stats.MemUsedMiB, MemoryTotalMiB: a.stats.MemTotalMiB,
		ScratchMiB: a.stats.ScratchUsed, ScratchTotalMiB: a.stats.ScratchTotal, VaultMiB: a.stats.VaultUsed, VaultTotalMiB: a.stats.VaultTotal}
	if s.CPUPercent >= 0 {
		u.CPUPercent = &s.CPUPercent
	}
	if w.used != nil {
		u.IntervalMS = a.at.Sub(w.used.SampledAt).Milliseconds()
	}
	w.stats, w.used = s, u
}

// update sends the parts that are new since the last record, and with none of
// them a heartbeat when one is due. A snapshot has all parts.
func (w *watcher) update(kind string) error {
	r := &helperipc.WatchRecord{Record: kind}
	parts := 0
	if p := w.state(); !reflect.DeepEqual(p, w.last.VM) {
		w.last.VM, r.VM = p, p
		parts++
	}
	if p := w.resources(); !reflect.DeepEqual(p, w.last.Resources) {
		w.last.Resources, r.Resources = p, p
		parts++
	}
	if p := w.net.read(w.d, w.vm); p != nil {
		r.Network = p
		parts++
	}
	if p := budgetOf(w.vm, time.Now()); !reflect.DeepEqual(p, w.last.Budget) {
		w.last.Budget, r.Budget = p, p
		parts++
	}
	if p := w.controls(); !reflect.DeepEqual(p, w.last.Controls) {
		w.last.Controls, r.Controls = p, p
		parts++
	}
	if parts == 0 {
		if time.Since(w.sent) < helperipc.WatchHeartbeatEvery-watchTick {
			return nil
		}
		r.Record = helperipc.WatchHeartbeat
	}
	return w.write(r)
}

func (w *watcher) write(r *helperipc.WatchRecord) error {
	w.seq++
	w.sent = time.Now()
	r.Seq, r.At, r.Name, r.Instance = w.seq, w.sent.UTC(), w.vm.Name, w.vm.Instance
	return w.send(r)
}

// ending says that this host stops the VM, or that the router has given it up.
// The list shows only later that it is gone.
func (w *watcher) ending() bool {
	v, ok := w.d.VMs.ByName(w.vm.Name)
	return !ok || v != w.vm || w.d.hostStops.has(w.vm.Name)
}

func (w *watcher) state() *helperipc.WatchVM {
	s := &helperipc.WatchVM{Label: w.info.Label, State: w.info.State, ExecState: w.info.ExecState, Started: time.Unix(w.info.Started, 0).UTC()}
	switch {
	case w.lost != nil:
		s.State, s.ExecState = helperipc.StateUnavailable, ""
		s.Reason = "The Scuro helper does not answer: " + helperipc.PlainError(w.lost.Error())
		return s
	case w.ending():
		s.State, s.ExecState = helperipc.StateStopping, ""
		return s
	}
	if w.failed || w.stats != nil {
		s.Health = healthOf(!w.failed, w.info.Started, time.Now())
		s.ExecState = execState(s.ExecState, w.stats)
	}
	return s
}

func (w *watcher) resources() *helperipc.WatchResources {
	res := w.vm.Pol().Resources
	r := &helperipc.WatchResources{Allocated: helperipc.WatchAllocated{VCPUs: res.VCPUs, MemoryMiB: res.MemoryMiB, ScratchMiB: res.ScratchMiB, VaultMiB: res.VaultMiB}}
	switch {
	case w.info.NoAgent || w.vm.NoAgent || w.d.Stats == nil:
		r.Reason = helperipc.WatchNoAgent
	case w.ending():
		r.Reason = helperipc.WatchStopping
	case w.info.State == helperipc.StatePaused:
		r.Reason = helperipc.WatchPaused
	case w.failed && healthOf(false, w.info.Started, time.Now()) == helperipc.HealthStarting:
		r.Reason = helperipc.WatchStarting
	case w.failed:
		r.Reason = helperipc.WatchNoReply
	case w.used == nil:
		r.Reason = helperipc.WatchWaiting
	default:
		r.Used = w.used
	}
	return r
}

func (w *watcher) controls() *helperipc.WatchControls {
	d, v := w.d, w.vm
	saved := ""
	if sv, ok := d.savedOf(v.Name, v.Owner); ok && !sv.Forget {
		saved = sv.Policy
	}
	c := &helperipc.WatchControls{NetworkBlocks: d.Controls.networkBlocks(v.Owner, v.Instance), Actions: []string{},
		PolicyHash: w.hashes[0].of(v.Pol(), ""), SavedPolicyHash: w.hashes[1].of(nil, saved)}
	if c.NetworkBlocks == nil {
		c.NetworkBlocks = []string{}
	}
	if w.ending() {
		return c
	}
	c.Actions = append(c.Actions, "stop")
	if !d.Controls.executionHeld(v.Owner) {
		switch w.info.State {
		case helperipc.StateRunning:
			c.Actions = append(c.Actions, "pause")
		case helperipc.StatePaused:
			c.Actions = append(c.Actions, "resume")
		}
	}
	if d.Controls != nil {
		switch blocked, byRoot := d.Controls.blockOf(v.Instance); {
		case !blocked:
			c.Actions = append(c.Actions, "network_block")
		case !byRoot || w.uid == 0:
			c.Actions = append(c.Actions, "network_restore")
		}
	}
	return c
}

// policyHash keeps the hash of a policy until the policy changes. Policies in
// force are never changed in place.
type policyHash struct {
	pol  *policy.Policy
	text string
	hash string
}

// of is the hash of p, or of the policy document text when p is nil.
func (h *policyHash) of(p *policy.Policy, text string) string {
	if h.pol == p && h.text == text {
		return h.hash
	}
	h.pol, h.text, h.hash = p, text, ""
	if p == nil && text != "" {
		p, _ = policy.Parse([]byte(text))
	}
	if p != nil {
		h.hash = p.Hash()
	}
	return h.hash
}

// watchedNet makes the network part when it changes.
type watchedNet struct {
	seen netState
	can  map[netSite]bool // whether OpAllowRead can add a rule, for the sites in the rows
	late bool             // some sites are not checked yet
	from func(host string, port int) bool
}

// netState has everything that decides what the network part says.
type netState struct {
	epoch         string
	seq, dropped  uint64
	refused       time.Time
	live          *policy.Policy
	saved         string
	blocked, once bool
}

type netSite struct {
	host string
	port int
}

// read returns the network part, or nil when it is as before.
func (n *watchedNet) read(d *Daemon, v *router.VM) *helperipc.WatchNetwork {
	a, denials := v.Activity(), v.Denials()
	now := netState{epoch: a.Epoch, seq: a.Seq, dropped: a.Dropped, live: v.Pol(), saved: d.savedPolicyText(v.Name, v.Owner),
		blocked: d.readBlocked(v.Owner, v.Instance) != nil, once: true}
	if len(denials) > 0 {
		now.refused = denials[0].At
	}
	if now == n.seen && !n.late {
		return nil
	}
	if now.live != n.seen.live || now.saved != n.seen.saved || now.blocked != n.seen.blocked || n.from == nil {
		n.can, n.from = nil, d.allowReadCheck(v)
	}
	n.seen, n.late = now, false
	can, checks := map[netSite]bool{}, 0
	out := &helperipc.WatchNetwork{Refused: []helperipc.DeniedInfo{}}
	out.NetActivity = *netRows(v, a, func(host string, port int) bool {
		s := netSite{host, port}
		ok, known := n.can[s]
		if !known {
			if checks == watchChecks {
				n.late = true // the next record has it
				return false
			}
			checks++
			ok = n.from(host, port)
		}
		can[s] = ok
		return ok
	})
	n.can = can
	rows := uint64(len(a.Entries))
	if out.Destinations = rows + a.Dropped; out.Destinations < rows {
		out.Destinations = math.MaxUint64
	}
	events := a.Events.TooManyStreams + a.Events.RateLimited + a.Events.Malformed
	if first := events + out.Destinations; a.Seq > first && first >= events {
		out.Repeats = a.Seq - first
	}
	for _, x := range denials {
		out.Refused = append(out.Refused, deniedInfo(x))
	}
	return out
}

// watches is what all streams share, so that more readers do not mean more
// questions to the helper and to the guests.
type watches struct {
	vms shared[[]helperipc.VMInfo]

	mu     sync.Mutex
	guests map[string]*watchedGuest // by instance
}

type watchedGuest struct {
	shared[*helperipc.VMStats]
	readers int
}

// list is the VM list of the helper, from this moment or from just before.
func (w *watches) list(h Helper) ([]helperipc.VMInfo, error) {
	vms, _, err := w.vms.get(watchSample/2, func() ([]helperipc.VMInfo, error) {
		resp, err := h.Do(helperipc.Request{Op: helperipc.OpList})
		if err != nil {
			return nil, err
		}
		if resp.Error != "" {
			return nil, errors.New(resp.Error)
		}
		return resp.VMs, nil
	})
	return vms, err
}

// guest returns the shared answers of the guest of an instance and a function
// that gives them back.
func (w *watches) guest(instance string) (*watchedGuest, func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	g := w.guests[instance]
	if g == nil {
		if w.guests == nil {
			w.guests = map[string]*watchedGuest{}
		}
		g = &watchedGuest{}
		w.guests[instance] = g
	}
	g.readers++
	return g, func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		if g.readers--; g.readers == 0 {
			delete(w.guests, instance)
		}
	}
}

// shared is one value for everybody who asks at about the same time.
type shared[T any] struct {
	mu  sync.Mutex
	at  time.Time
	v   T
	err error
}

// get returns the value and when it was read. It reads a new one when the last
// is older than age. Others who ask meanwhile wait for the same answer.
func (s *shared[T]) get(age time.Duration, read func() (T, error)) (T, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.at.IsZero() || time.Since(s.at) >= age {
		s.v, s.err = read()
		s.at = time.Now()
	}
	return s.v, s.at, s.err
}

// counts is a count for each name, with its own lock.
type counts struct {
	mu sync.Mutex
	n  map[string]int
}

func (c *counts) add(name string, by int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n == nil {
		c.n = map[string]int{}
	}
	if c.n[name] += by; c.n[name] == 0 {
		delete(c.n, name)
	}
}

func (c *counts) has(name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n[name] != 0
}

// budgetOf is the byte budget of v and its use.
func budgetOf(v *router.VM, now time.Time) *helperipc.WatchBudget {
	return budgetState(v.Pol().Network.ByteBudget, v.BudgetUse(), !v.BudgetUncertain(), now)
}

// budgetState is the budget b with its use, which is not known after a restart
// of the service.
func budgetState(b *policy.ByteBudget, use []router.BudgetUse, known bool, now time.Time) *helperipc.WatchBudget {
	out := &helperipc.WatchBudget{Counters: []helperipc.WatchCounter{}}
	if b == nil {
		return out
	}
	out.Limited, out.State, out.PerDestination = true, "ok", b.PerDestination
	out.Period = cmp.Or(b.Period, policy.BudgetRun)
	if t, ok := router.BudgetResets(b.Period, now); ok {
		out.ResetsAt = &t
	}
	if !known {
		out.State, use = "unknown", nil
	}
	if !b.PerDestination {
		// One budget for the VM, which has no counter before the first byte.
		one := router.BudgetUse{}
		if i := slices.IndexFunc(use, func(u router.BudgetUse) bool { return u.Key == "" }); i >= 0 {
			one = use[i]
		}
		use = []router.BudgetUse{one}
	}
	for i, u := range use {
		if i == watchScopes {
			out.More = len(use) - i
		}
		for _, dir := range []struct {
			name string
			used uint64
			mib  int
		}{{"upload", u.Up, b.UploadMiB}, {"download", u.Down, b.DownloadMiB}} {
			if dir.mib == 0 {
				continue
			}
			c := helperipc.WatchCounter{Scope: cmp.Or(u.Key, "vm"), Direction: dir.name, LimitBytes: uint64(dir.mib) << 20}
			if known {
				c.UsedBytes = &dir.used
				switch {
				case dir.used >= c.LimitBytes:
					out.State = "spent"
				case dir.used/9 >= c.LimitBytes/10 && out.State == "ok":
					out.State = "near"
				}
			}
			if i < watchScopes {
				out.Counters = append(out.Counters, c)
			}
		}
	}
	return out
}
