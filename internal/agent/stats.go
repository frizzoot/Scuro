package agent

import (
	"net"
	"sync"
	"time"

	"scuro/internal/buildinfo"
	"scuro/internal/policy"
	"scuro/internal/proto"
)

// statsMinWindow is the shortest span CPU use is measured over. Requests that
// come faster (several dashboards) get the previous figure, so a tiny window
// cannot show 0% or 100% by chance.
const statsMinWindow = time.Second

// cpuSampler turns the cumulative busy/total CPU ticks in /proc/stat into a
// percentage since the previous request. Before the first request it starts
// from zero ticks, so the first answer is the average since boot.
type cpuSampler struct {
	mu          sync.Mutex
	at          time.Time
	busy, total uint64
	last        int
}

var cpu = &cpuSampler{}

func (s *cpuSampler) percent(now time.Time, busy, total uint64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.at.IsZero() && now.Sub(s.at) < statsMinWindow {
		return s.last
	}
	pct := 0
	if total > s.total && busy >= s.busy {
		pct = int((busy - s.busy) * 100 / (total - s.total))
	}
	if pct > 100 {
		pct = 100
	}
	s.at, s.busy, s.total, s.last = now, busy, total, pct
	return pct
}

// handleStats answers a health request from the host on ServicePort. Like a
// clean stop, only the host may ask, and the request carries nothing else.
func handleStats(c net.Conn, hdr proto.InboundHeader) {
	if hdr.From != policy.PeerHost || hdr.Port != 0 || hdr.Attest != nil || hdr.Shutdown {
		return
	}
	rep, err := collectStats()
	if err != nil {
		Logf("stats: %v", err)
		return
	}
	ready := execCtx.Load() != nil
	rep.ExecReady = &ready
	rep.Build = buildinfo.Current()
	proto.Write(c, proto.TypeStatsReply, rep)
}
