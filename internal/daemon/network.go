package daemon

import (
	"encoding/json"
	"sort"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

// network answers OpNetwork: the network rules of the running and saved VMs
// uid may manage (everyone's, for root). VMs of other users are left out, so
// the screen never shows what they allow.
func (d *Daemon) network(uid int) []helperipc.VMNet {
	var out []helperipc.VMNet
	may := func(owner int) bool { return d.NoOwners || uid == 0 || uid == owner }
	running := d.VMs.policies()
	for _, v := range running {
		if may(v.Owner) {
			out = append(out, describeNet(v.Pol, true, ownerName(v.Owner)))
		}
	}
	if sv := d.saved(); sv != nil {
		for _, v := range sv.List() {
			if _, up := running[v.Name]; up || !may(v.Owner) {
				continue
			}
			p, err := policy.Parse([]byte(v.Policy))
			if err != nil {
				continue
			}
			out = append(out, describeNet(p, false, ownerName(v.Owner)))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func describeNet(p *policy.Policy, running bool, owner string) helperipc.VMNet {
	n := p.Network
	v := helperipc.VMNet{Name: p.Name, Running: running, Owner: owner, E2E: n.EndToEnd != policy.EndToEndOff, FullInternet: n.FullInternet()}
	for _, r := range n.Routes {
		v.Routes = append(v.Routes, helperipc.NetRoute{To: r.To, Port: r.Port})
	}
	for _, r := range n.Remote {
		v.Remote = append(v.Remote, helperipc.NetRemote{Peer: r.Peer, VM: r.VM, Port: r.Port})
	}
	for _, l := range n.Listen {
		v.Listen = append(v.Listen, helperipc.NetListen{Port: l.Port, From: append([]string(nil), l.From...)})
	}
	for _, h := range n.HostServices {
		v.HostPorts = append(v.HostPorts, h.Port)
	}
	for _, e := range n.Egress {
		if e.Internal && e.CIDR != "" {
			v.Internal = append(v.Internal, e.CIDR)
		}
	}
	sort.Ints(v.HostPorts)
	return v
}

// policyGeneration names the policy state of every VM uid may manage: each
// running VM's instance and rules in force, and each saved definition. It
// is a digest of that state, so the same value means the same policies, and
// reads of one VM at a time can tell whether they saw one state.
func (d *Daemon) policyGeneration(uid int) string {
	may := func(owner int) bool { return d.NoOwners || uid == 0 || uid == owner }
	var parts []string
	for name, v := range d.VMs.policies() {
		if may(v.Owner) {
			parts = append(parts, baseHash("running", name, v.Instance, v.Pol.Hash()))
		}
	}
	if sv := d.saved(); sv != nil {
		for _, v := range sv.List() {
			if may(v.Owner) {
				parts = append(parts, baseHash("saved", v.Name, savedBase(v)))
			}
		}
	}
	sort.Strings(parts) // map order varies
	return baseHash(parts...)
}

// policyRead answers OpPolicies with the rows and the generation they were
// read at. A change between the two readings of the generation reads again,
// so the rows belong to the generation they carry.
func (d *Daemon) policyRead(uid int, only string) helperipc.Response {
	for range 4 {
		gen := d.policyGeneration(uid)
		rows := d.policies(uid, only)
		if d.policyGeneration(uid) == gen {
			return helperipc.Response{Policies: rows, PolicyGeneration: gen}
		}
	}
	// Still changing: rows without a generation, which a reader of several
	// VMs treats as not confirmed.
	return helperipc.Response{Policies: d.policies(uid, only)}
}

// policies answers OpPolicies: the policy in force for the running and saved
// VMs uid may manage (everyone's, for root), or only the VM only when it is
// set.
func (d *Daemon) policies(uid int, only string) []helperipc.VMPolicy {
	var out []helperipc.VMPolicy
	may := func(name string, owner int) bool {
		return (only == "" || name == only) && (d.NoOwners || uid == 0 || uid == owner)
	}
	running := d.VMs.policies()
	sv := d.saved()
	for name, v := range running {
		if !may(name, v.Owner) {
			continue
		}
		b, err := json.Marshal(v.Pol)
		if err != nil {
			continue
		}
		row := helperipc.VMPolicy{Name: name, Running: true, Text: string(b), Base: liveBase(v.Instance, v.Pol, d.savedPolicyText(name, v.Owner))}
		if saved, ok := d.savedOf(name, v.Owner); ok {
			old, err := policy.Parse([]byte(saved.Policy))
			row.SavedDiffers = err != nil || !sameRules(old, v.Pol)
			if row.SavedDiffers {
				row.SavedText, row.SavedBase = saved.Policy, savedBase(saved)
			}
		}
		out = append(out, row)
	}
	if sv != nil {
		for _, v := range sv.List() {
			if _, up := running[v.Name]; !up && may(v.Name, v.Owner) {
				out = append(out, helperipc.VMPolicy{Name: v.Name, Text: v.Policy, Base: savedBase(v)})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
