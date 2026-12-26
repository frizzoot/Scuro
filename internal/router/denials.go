package router

import (
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"scuro/internal/policy"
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
}

// noteDenial remembers a refusal for the operator's detail view. It is router
// memory only: nothing is stored, the newest maxDenials are kept, and a
// router restart drops them. It is a convenience, not a log (the daemon log
// is the record).
func (v *VM) noteDenial(dest, reason string) {
	v.noteConnection(dest, reason, "inspection", "denied")
}

func (v *VM) LastStream() Denial {
	v.dmu.Lock()
	defer v.dmu.Unlock()
	return v.lastStream
}

func (v *VM) noteConnection(dest, reason, kind, code string) {
	d := Denial{At: time.Now(), Dest: clipText(dest), Reason: clipText(reason), Kind: kind, Code: code}
	v.dmu.Lock()
	defer v.dmu.Unlock()
	if code == "stream_open" {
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

// operatorReason turns the terse text a guest gets into the reason the
// operator reads. The guest never sees this.
func operatorReason(msg string) string {
	switch msg {
	case "destination not allowed":
		return "Not allowed by the policy"
	case "port not allowed":
		return "Port is always blocked"
	case "destination resolves to a denied address":
		return "Name resolves to a denied address"
	case "inspection is off on this host":
		return "Inspection is off on this host"
	case "route not allowed":
		// Either end may be the one that is missing: this VM's route, the
		// other VM's listen rule, or the other VM itself. The detail view
		// says which, from both policies.
		return "Route not allowed"
	case "route needs end-to-end encryption on both VMs":
		return "Route needs end-to-end on both VMs"
	case "connect rate exceeded":
		return "Connect rate exceeded"
	case "byte budget used up":
		return "Byte budget used up"
	case "byte budget unknown after daemon restart":
		return "Byte budget unknown after daemon restart"
	case "too many open streams":
		return "Too many open streams"
	case "malformed request", "need port and exactly one of host or vm":
		return "Malformed request"
	}
	if msg == "" {
		return "Refused"
	}
	return strings.ToUpper(msg[:1]) + msg[1:]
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
