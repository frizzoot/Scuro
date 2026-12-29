package router

import (
	"context"
	"errors"
	"math"
	"net"
	"net/netip"
	"sync"
	"time"

	"scuro/internal/policy"
)

// Traffic from a VM to outside hosts passes through a meteredConn on the
// guest side of the stream, so the limits hold for opaque and inspected
// streams alike and the guest cannot get around them: Read is what the VM
// sends out, Write is what comes back.

// errBudget ends a stream whose byte budget is used up.
var errBudget = errors.New("byte budget used up")

const (
	shapeChunk    = 16 << 10 // largest piece written between waits
	minShapeBurst = 64 << 10 // bytes that always pass at once
	maxBudgetKeys = 512      // per-destination counters kept per VM
)

// shaper is a token bucket measured in bytes. The rate comes from the policy
// in force at each call, so a live policy change takes effect at once.
type shaper struct {
	mu     sync.Mutex
	tokens float64
	last   time.Time
}

// wait charges n bytes at mbit megabits per second and returns how long the
// caller should pause so the average stays at the limit. Bursts of up to one
// second at the limit (at least minShapeBurst) go through immediately.
func (s *shaper) wait(n, mbit int) time.Duration {
	if mbit <= 0 || n <= 0 {
		return 0
	}
	rate := float64(mbit) * 1e6 / 8
	burst := max(rate, minShapeBurst)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.last.IsZero() {
		s.tokens = burst
	} else {
		s.tokens = min(burst, s.tokens+now.Sub(s.last).Seconds()*rate)
	}
	s.last = now
	s.tokens -= float64(n)
	if s.tokens >= 0 {
		return 0
	}
	return time.Duration(-s.tokens / rate * float64(time.Second))
}

// usage counts the bytes of one budget in one period.
type usage struct {
	window   time.Time // start of the period these counts belong to
	up, down uint64
}

func budgetWindow(period string, now time.Time) time.Time {
	switch period {
	case policy.BudgetHour:
		return now.UTC().Truncate(time.Hour)
	case policy.BudgetDay:
		return now.UTC().Truncate(24 * time.Hour)
	}
	return time.Time{}
}

// budgetFor returns the VM's counters for key at the current time, starting
// them over when the period has turned. Callers hold v.bwMu.
func (v *VM) budgetFor(b *policy.ByteBudget, key string, now time.Time) *usage {
	w := budgetWindow(b.Period, now)
	u := v.budgets[key]
	switch {
	case u != nil && !u.window.Equal(w):
		*u = usage{window: w}
	case u == nil:
		if len(v.budgets) >= maxBudgetKeys {
			// Policy changes can leave more keys than one policy has rules.
			// Counters of an earlier period say nothing any more.
			for k, old := range v.budgets {
				if !old.window.Equal(w) {
					delete(v.budgets, k)
				}
			}
		}
		if len(v.budgets) >= maxBudgetKeys {
			// What cannot be counted counts as used up.
			return &usage{window: w, up: math.MaxUint64, down: math.MaxUint64}
		}
		if v.budgets == nil {
			v.budgets = map[string]*usage{}
		}
		u = &usage{window: w}
		v.budgets[key] = u
	}
	return u
}

// charge counts n bytes against the VM's budget (the one for key, when the
// budget is per destination) and returns how many of them fit.
func (v *VM) charge(key string, up bool, n int) int {
	b := v.Pol().Network.ByteBudget
	if b == nil || n <= 0 {
		return n
	}
	limit := uint64(b.DownloadMiB) << 20
	if up {
		limit = uint64(b.UploadMiB) << 20
	}
	if limit == 0 { // this direction is not limited
		return n
	}
	if v.BudgetUncertain() {
		return 0
	}
	if !b.PerDestination {
		key = ""
	}
	v.bwMu.Lock()
	defer v.bwMu.Unlock()
	u := v.budgetFor(b, key, time.Now())
	c := &u.down
	if up {
		c = &u.up
	}
	left := uint64(0)
	if *c < limit {
		left = limit - *c
	}
	got := uint64(n)
	if got > left {
		got = left
	}
	*c += got
	return int(got)
}

// budgetSpent reports whether a VM-wide budget is already used up in either
// direction, so new connections can be refused up front. A per-destination
// budget is checked on the stream itself. Unknown recovery usage blocks both
// forms up front, so a new destination cannot obtain a fresh allowance.
func (v *VM) budgetSpent() bool {
	b := v.Pol().Network.ByteBudget
	if b != nil && v.BudgetUncertain() && (b.UploadMiB > 0 || b.DownloadMiB > 0) {
		return true
	}
	if b == nil || b.PerDestination {
		return false
	}
	v.bwMu.Lock()
	defer v.bwMu.Unlock()
	u := v.budgetFor(b, "", time.Now())
	return b.UploadMiB > 0 && u.up >= uint64(b.UploadMiB)<<20 ||
		b.DownloadMiB > 0 && u.down >= uint64(b.DownloadMiB)<<20
}

// ruleKey names the egress rule that lets the VM reach the destination, for
// per-destination budgets: a wildcard rule is one destination, so inventing
// new names under it does not buy a fresh budget.
func ruleKey(p *policy.Policy, host string, addr netip.Addr, port int) string {
	for _, e := range p.Network.Egress {
		if !hasPort(e.Ports, port) {
			continue
		}
		switch {
		case host != "" && e.Host != "" && hostMatches(e.Host, host):
			return "host:" + e.Host
		case addr.IsValid() && e.CIDR != "":
			if pfx, err := netip.ParsePrefix(e.CIDR); err == nil && pfx.Contains(addr.Unmap()) {
				return "cidr:" + e.CIDR
			}
		}
	}
	return "other"
}

// meter wraps the guest side of an outside stream. Closing it, or the end of
// ctx, also ends a pause that the bandwidth limit made.
func (v *VM) meter(ctx context.Context, c net.Conn, key string) net.Conn {
	ctx, cancel := context.WithCancel(ctx)
	return &meteredConn{Conn: c, vm: v, key: key, ctx: ctx, cancel: cancel}
}

type meteredConn struct {
	net.Conn
	vm     *VM
	key    string
	ctx    context.Context
	cancel context.CancelFunc
}

func (m *meteredConn) Close() error {
	m.cancel()
	return m.Conn.Close()
}

// pause waits for d, or until the stream ends. A slow limit shared by many
// streams can ask for minutes, and a policy change must not wait for them.
func (m *meteredConn) pause(d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-m.ctx.Done():
		return net.ErrClosed
	}
}

func (m *meteredConn) Read(p []byte) (int, error) {
	n, err := m.Conn.Read(p)
	if n == 0 {
		return n, err
	}
	if got := m.vm.charge(m.key, true, n); got < n {
		return got, errBudget
	}
	if bw := m.vm.Pol().Network.Bandwidth; bw != nil {
		if perr := m.pause(m.vm.shapeUp.wait(n, bw.UpMbit)); perr != nil {
			return 0, perr
		}
	}
	return n, err
}

func (m *meteredConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if m.vm.Pol().Network.Bandwidth == nil {
		got := m.vm.charge(m.key, false, len(p))
		if got < len(p) {
			written := 0
			if got > 0 {
				written, _ = m.Conn.Write(p[:got])
			}
			return written, errBudget
		}
		return m.Conn.Write(p)
	}
	written := 0
	for len(p) > 0 {
		chunk := p[:min(len(p), shapeChunk)]
		got := m.vm.charge(m.key, false, len(chunk))
		if got < len(chunk) {
			if got > 0 {
				n, _ := m.Conn.Write(chunk[:got])
				written += n
			}
			return written, errBudget
		}
		if bw := m.vm.Pol().Network.Bandwidth; bw != nil {
			if err := m.pause(m.vm.shapeDown.wait(len(chunk), bw.DownMbit)); err != nil {
				return written, err
			}
		}
		n, err := m.Conn.Write(chunk)
		written += n
		if err != nil {
			return written, err
		}
		p = p[len(chunk):]
	}
	return written, nil
}

// CloseWrite keeps half-close working through the wrapper.
func (m *meteredConn) CloseWrite() error {
	if cw, ok := m.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return m.Conn.Close()
}
