package router

import (
	"crypto/rand"
	"encoding/hex"
	"math"
	"net/netip"
	"time"

	"scuro/internal/policy"
)

// maxActivity is the number of rows that a VM keeps in each of its two lists.
const maxActivity = 64

// activity counts what a VM did with sites outside, by destination and result.
// It is router memory only, like the denials: nothing is stored, and it starts
// again with the VM and with the daemon. The guest chooses the names, so the
// lists are bounded, and opened streams have a list of their own that a flood
// of refusals cannot empty.
type activity struct {
	epoch   string // names this observation, so that seq can be compared
	since   time.Time
	seq     uint64 // one more for each event
	dropped uint64 // rows removed to make room
	events  ActivityEvents
	opened  map[activityKey]*ActivityEntry
	other   map[activityKey]*ActivityEntry
}

type activityKey struct {
	host string
	port int
	code Cause
}

// ActivityEvents counts what the router refused before it knew, or looked at,
// the destination.
type ActivityEvents struct {
	TooManyStreams, RateLimited, Malformed uint64
}

// ActivityEntry is one destination with one result. Host is a normalized name
// or an address, and "" when the guest gave something that is neither.
type ActivityEntry struct {
	Host                string
	Port                int
	Kind                CauseKind
	Code                Cause
	Count               uint64
	FirstSeen, LastSeen time.Time
	LastSeq             uint64
}

// Activity is a copy of what a VM did, with its entries in no fixed order.
type Activity struct {
	Epoch   string
	Since   time.Time
	Seq     uint64
	Dropped uint64
	Events  ActivityEvents
	Entries []ActivityEntry
}

// StartActivity begins the observation of v. The registry calls it when it
// adds the VM. Later calls change nothing.
func (v *VM) StartActivity() {
	v.dmu.Lock()
	defer v.dmu.Unlock()
	v.startActivity(time.Now())
}

func (v *VM) startActivity(now time.Time) *activity {
	if v.activity == nil {
		var id [16]byte
		rand.Read(id[:])
		v.activity = &activity{epoch: hex.EncodeToString(id[:]), since: now,
			opened: map[activityKey]*ActivityEntry{}, other: map[activityKey]*ActivityEntry{}}
	}
	return v.activity
}

// add counts one event. Only connections to the outside get a row.
func (a *activity) add(t target, cause Cause, now time.Time) {
	switch cause {
	case TooManyStreams:
		addTo(&a.seq, 1)
		addTo(&a.events.TooManyStreams, 1)
		return
	case RateLimited:
		addTo(&a.seq, 1)
		addTo(&a.events.RateLimited, 1)
		return
	case Malformed:
		addTo(&a.seq, 1)
		addTo(&a.events.Malformed, 1)
		return
	}
	if cause.Kind() == "" || t.vm != "" || t.kind != "egress" && t.kind != "inspection" {
		return
	}
	host := activityHost(t.host)
	if host == policy.HostDomain {
		return
	}
	addTo(&a.seq, 1)
	k := activityKey{host, t.port, cause}
	rows := a.other
	if cause == Opened {
		rows = a.opened
	}
	e := rows[k]
	if e == nil {
		if len(rows) >= maxActivity {
			var oldest activityKey
			least := uint64(math.MaxUint64)
			for k, e := range rows {
				if e.LastSeq <= least {
					oldest, least = k, e.LastSeq
				}
			}
			delete(rows, oldest)
			addTo(&a.dropped, 1)
		}
		e = &ActivityEntry{Host: host, Port: t.port, Kind: cause.Kind(), Code: cause, FirstSeen: now}
		rows[k] = e
	}
	addTo(&e.Count, 1)
	e.LastSeen, e.LastSeq = now, a.seq
}

// addTo adds to a counter that stays at its largest value.
func addTo(n *uint64, by uint64) {
	if *n > math.MaxUint64-by {
		*n = math.MaxUint64
		return
	}
	*n += by
}

// activityHost is host as a normalized name or address, or "". Text that is
// neither is not kept: it could be anything.
func activityHost(host string) string {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap().WithZone("").String()
	}
	return normalizeHost(host)
}

// noteOverload counts a connection that was closed before the guest could say
// what it wanted, because the VM has too many.
func (v *VM) noteOverload() {
	v.dmu.Lock()
	defer v.dmu.Unlock()
	now := time.Now()
	v.startActivity(now).add(target{}, TooManyStreams, now)
}

// Activity returns what v did with sites outside since its observation began.
func (v *VM) Activity() Activity {
	v.dmu.Lock()
	defer v.dmu.Unlock()
	a := v.startActivity(time.Now())
	out := Activity{Epoch: a.epoch, Since: a.since, Seq: a.seq, Dropped: a.dropped, Events: a.events,
		Entries: make([]ActivityEntry, 0, len(a.opened)+len(a.other))}
	for _, rows := range []map[activityKey]*ActivityEntry{a.opened, a.other} {
		for _, e := range rows {
			out.Entries = append(out.Entries, *e)
		}
	}
	return out
}
