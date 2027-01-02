package daemon

import (
	"sync"
	"time"

	"scuro/internal/helperipc"
)

// startingGrace is how long a VM may take to start answering before an
// agent that stays silent counts as no-reply.
const startingGrace = 90 * time.Second

// addHealth asks every running VM's agent for its health and resource use,
// all at once, and fills in Health and Stats. Paused VMs are not asked (their
// vCPUs are frozen). A missing or invalid reply is unhealthy after boot grace.
func (d *Daemon) addHealth(vms []helperipc.VMInfo, now time.Time) {
	if d.Stats == nil {
		return
	}
	var wg sync.WaitGroup
	for i := range vms {
		v := &vms[i]
		if v.NoAgent || (v.State != "" && v.State != helperipc.StateRunning) {
			continue // no agent to ask, or vCPUs frozen
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := d.Stats(v.Name)
			switch {
			case err == nil:
				v.Health, v.Stats = helperipc.HealthOK, st
				if d.VMs != nil {
					if current, ok := d.VMs.ByName(v.Name); ok && current.Instance == v.Instance && current.CID == v.CID && current.Pol() != nil && current.Pol().Network.HostExec {
						v.ExecState = execState(v.ExecState, st)
					}
				}
			default:
				v.Health = healthOf(false, v.Started, now)
			}
		}()
	}
	wg.Wait()
}

// healthOf is the health of a VM that started at started, in Unix seconds, and
// whose agent answered the last question or not.
func healthOf(answered bool, started int64, now time.Time) string {
	switch {
	case answered:
		return helperipc.HealthOK
	case started != 0 && now.Sub(time.Unix(started, 0)) > startingGrace:
		return helperipc.HealthNoReply
	}
	return helperipc.HealthStarting
}

// execState completes the state that Registry.annotate left at "unknown" with
// what the agent said.
func execState(state string, st *helperipc.VMStats) string {
	switch {
	case state != "unknown" || st == nil || st.ExecReady == nil:
		return state
	case *st.ExecReady:
		return "ready"
	}
	return "pending"
}
