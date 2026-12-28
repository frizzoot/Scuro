package daemon

import (
	"maps"
	"slices"
	"sort"
	"sync"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/router"
)

// Registry is the set of running VMs. It implements router.Registry.
type Registry struct {
	mu     sync.RWMutex
	byName map[string]*router.VM
	byCID  map[uint32]*router.VM
}

func NewRegistry() *Registry {
	return &Registry{byName: map[string]*router.VM{}, byCID: map[uint32]*router.VM{}}
}

func (r *Registry) ByCID(cid uint32) (*router.VM, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	v, ok := r.byCID[cid]
	return v, ok
}

func (r *Registry) ByName(name string) (*router.VM, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	v, ok := r.byName[name]
	return v, ok
}

// Running returns every registered VM.
func (r *Registry) Running() []*router.VM {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Collect(maps.Values(r.byName))
}

// Add registers a VM, evicting any stale entry with the same name or CID.
func (r *Registry) Add(v *router.VM) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if old, ok := r.byCID[v.CID]; ok {
		delete(r.byName, old.Name)
	}
	if old, ok := r.byName[v.Name]; ok {
		delete(r.byCID, old.CID)
	}
	v.StartActivity()
	r.byName[v.Name] = v
	r.byCID[v.CID] = v
}

// Remove unregisters a VM by name.
func (r *Registry) Remove(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if v, ok := r.byName[name]; ok {
		delete(r.byCID, v.CID)
		delete(r.byName, name)
	}
}

// annotate fills in what only the daemon knows: the ports each VM's policy
// lets the host reach.
func (r *Registry) annotate(vms []helperipc.VMInfo, noInspect bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for i := range vms {
		v, ok := r.byName[vms[i].Name]
		if !ok || v.Pol() == nil || v.CID != vms[i].CID || v.Instance != vms[i].Instance {
			continue
		}
		vms[i].Owner = ownerName(v.Owner)
		switch {
		case v.NoAgent || vms[i].NoAgent:
			vms[i].ExecState = "unavailable"
		case vms[i].State == helperipc.StatePaused:
			vms[i].ExecState = "paused"
		case !v.Pol().Network.HostExec:
			vms[i].ExecState = "disabled"
		default:
			vms[i].ExecState = "unknown"
		}
		res, net := v.Pol().Resources, v.Pol().Network
		vms[i].Spec = &helperipc.VMSpec{VCPUs: res.VCPUs, MemoryMiB: res.MemoryMiB, ScratchMiB: res.ScratchMiB, VaultMiB: res.VaultMiB, Egress: len(net.Egress), Routes: len(net.Routes) + len(net.Remote), FullInternet: net.FullInternet()}
		vms[i].Channel = v.Channel()
		if v.Secure {
			vms[i].ChannelKeyExchange = v.ObservedKeyExchange()
		}
		vms[i].Inspect = inspectLabel(v.Pol(), noInspect)
		vms[i].ChecksOff = nil
		if v.Pol().Image.DiskVerify == policy.DiskVerifyOff {
			vms[i].ChecksOff = append(vms[i].ChecksOff, helperipc.CheckDiskHash)
		}
		if v.Pol().Image.RollbackProtection == policy.RollbackOff {
			vms[i].ChecksOff = append(vms[i].ChecksOff, helperipc.CheckRollback)
		}
		// The helper says whether it attached a TPM; only the router knows
		// whether the agent has enrolled its attestation key.
		if vms[i].TPM == helperipc.TPMAttached {
			vms[i].TPM = helperipc.TPMWaiting
			if v.AK() != nil {
				vms[i].TPM = helperipc.TPMMeasured
			}
		}
		vms[i].HostPorts = hostPorts(v.Pol())
	}
}

// hostPorts are the ports in a VM that its policy lets this host reach.
func hostPorts(p *policy.Policy) []int {
	var ports []int
	for _, l := range p.Network.Listen {
		if slices.Contains(l.From, policy.PeerHost) {
			ports = append(ports, l.Port)
		}
	}
	sort.Ints(ports)
	return ports
}

// livePolicy is a running VM's policy and owner.
type livePolicy struct {
	Pol      *policy.Policy
	Owner    int
	Instance string
}

// policies returns the policy of every running VM, by name.
func (r *Registry) policies() map[string]livePolicy {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := map[string]livePolicy{}
	for name, v := range r.byName {
		if v.Pol() != nil {
			out[name] = livePolicy{v.Pol(), v.Owner, v.Instance}
		}
	}
	return out
}

// secretUsers maps "owner uid/secret name" to the running VMs of that owner
// whose policy names the secret.
func (r *Registry) secretUsers() map[secretKey][]string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := map[secretKey][]string{}
	for name, v := range r.byName {
		if v.Pol() == nil {
			continue
		}
		for _, sr := range v.Pol().Network.Secrets {
			k := secretKey{v.Owner, sr.Name}
			out[k] = append(out[k], name)
		}
	}
	return out
}

// Sync drops every VM the helper no longer reports as running.
func (r *Registry) Sync(running []helperipc.VMInfo) {
	alive := map[string]helperipc.VMInfo{}
	for _, v := range running {
		alive[v.Name] = v
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for name, v := range r.byName {
		if info, ok := alive[name]; !ok || info.CID != v.CID || info.Instance != v.Instance {
			delete(r.byName, name)
			delete(r.byCID, v.CID)
		}
	}
}

// inspectLabel says what the router reads for a VM with policy p: see
// helperipc.VMInfo.Inspect.
func inspectLabel(p *policy.Policy, noInspect bool) string {
	readOnly := false
	for _, e := range p.Network.Egress {
		if e.Access == policy.AccessReadOnly {
			readOnly = true
		}
	}
	swap := len(p.Network.Secrets) > 0
	switch {
	case !readOnly && !swap:
		return ""
	case noInspect:
		return helperipc.InspectOff
	case readOnly && swap:
		return helperipc.InspectBoth
	case swap:
		return helperipc.InspectSwap
	}
	return helperipc.InspectReadOnly
}
