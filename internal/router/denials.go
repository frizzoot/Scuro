package router

import (
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"scuro/internal/policy"
	"scuro/internal/proto"
)

// maxDenials is how many recent refusals the router keeps per VM.
const maxDenials = 20

// maxDenialText bounds the guest-chosen text kept in one record.
const maxDenialText = 120

// Denial is one refused connection or request, as the operator sees it.
// Dest is guest-chosen text and is clipped; show it only after cleaning.
type Denial struct {
	At           time.Time
	Dest, Reason string
	Kind, Code   string
	Cause        Cause
}

// target is what a guest asked for. The names are guest-chosen text.
type target struct {
	host, vm string
	port     int
	kind     string // "egress", "host_service", "route", "peer" or "inspection"
}

func connTarget(req proto.ConnectRequest) target {
	t := target{host: req.Host, vm: req.VM, port: req.Port, kind: "egress"}
	if req.VM != "" {
		t.kind = "route"
		if _, _, ok := policy.SplitRemoteName(req.VM); ok {
			t.kind = "peer"
		}
	} else if normalizeHost(req.Host) == policy.HostDomain {
		t.kind = "host_service"
	}
	return t
}

// noteRequest notes one HTTP request that was refused on an inspected stream.
func (v *VM) noteRequest(host string, port int, cause Cause, why string) {
	v.note(target{host: host, port: port, kind: "inspection"}, proto.CodeDenied, cause, why)
}

func (v *VM) LastStream() Denial {
	v.dmu.Lock()
	defer v.dmu.Unlock()
	return v.lastStream
}

// note remembers an opened stream, or a refusal for the operator's detail
// view. It is router memory only: nothing is stored, the newest maxDenials are
// kept, and a router restart drops them. It is a convenience, not a log (the
// daemon log is the record). why, when set, says more than the text of cause.
func (v *VM) note(t target, code string, cause Cause, why string) {
	if why == "" {
		why = cause.operatorText()
	}
	if cause == Opened {
		code = "stream_open"
	}
	d := Denial{At: time.Now(), Dest: clipText(destText(t.host, t.vm, t.port)), Reason: clipText(why), Kind: t.kind, Code: code, Cause: cause}
	v.dmu.Lock()
	defer v.dmu.Unlock()
	v.startActivity(d.At).add(t, cause, d.At)
	if cause == Opened {
		v.lastStream = d
		return
	}
	if len(v.denials) == maxDenials {
		copy(v.denials, v.denials[1:])
		v.denials = v.denials[:maxDenials-1]
	}
	v.denials = append(v.denials, d)
}

// Denials returns the recent refusals, newest first.
func (v *VM) Denials() []Denial {
	v.dmu.Lock()
	defer v.dmu.Unlock()
	out := make([]Denial, len(v.denials))
	for i, d := range v.denials {
		out[len(out)-1-i] = d
	}
	return out
}

func clipText(s string) string {
	if len(s) <= maxDenialText {
		return s
	}
	s = s[:maxDenialText]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// sentence starts s with a capital letter.
func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// destText names what the guest asked for.
func destText(host, vm string, port int) string {
	switch {
	case vm != "":
		return vm + ":" + strconv.Itoa(port)
	case host != "":
		return host + ":" + strconv.Itoa(port)
	}
	return "-"
}

// BudgetUse is the bytes counted so far in the current period.
type BudgetUse struct {
	Key      string // "" for the whole VM, else "host:NAME" or "cidr:RANGE"
	Up, Down uint64
}

// BudgetUse lists the counters of the period in force, largest first. A
// counter whose period has turned counts as zero and is left out.
func (v *VM) BudgetUse() []BudgetUse {
	b := v.Pol().Network.ByteBudget
	if b == nil {
		return nil
	}
	w := budgetWindow(b.Period, time.Now())
	v.bwMu.Lock()
	defer v.bwMu.Unlock()
	var out []BudgetUse
	for k, u := range v.budgets {
		if u.window.Equal(w) {
			out = append(out, BudgetUse{k, u.up, u.down})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, c := out[i].Up+out[i].Down, out[j].Up+out[j].Down
		if a != c {
			return a > c
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// BudgetResets says when the counters start over: "start" (period run), or
// the time of the next hour or day.
func BudgetResets(period string, now time.Time) (time.Time, bool) {
	switch period {
	case policy.BudgetHour:
		return now.UTC().Truncate(time.Hour).Add(time.Hour), true
	case policy.BudgetDay:
		return now.UTC().Truncate(24 * time.Hour).Add(24 * time.Hour), true
	}
	return time.Time{}, false
}
