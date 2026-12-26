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
				if v.ExecState == "unknown" && st != nil && st.ExecReady != nil && d.VMs != nil {
					if current, ok := d.VMs.ByName(v.Name); ok && current.Instance == v.Instance && current.CID == v.CID && current.Pol() != nil && current.Pol().Network.HostExec {
						v.ExecState = "pending"
						if *st.ExecReady {
							v.ExecState = "ready"
						}
					}
				}
			case v.Started != 0 && now.Sub(time.Unix(v.Started, 0)) > startingGrace:
				v.Health = helperipc.HealthNoReply
			default:
				v.Health = helperipc.HealthStarting
			}
		}()
	}
	wg.Wait()
}
