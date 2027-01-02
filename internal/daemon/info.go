package daemon

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/router"
)

// info answers OpInfo: the policy of name, running or saved, as VMDetail.
// The caller has already checked that uid may manage the VM.
func (d *Daemon) info(name string) helperipc.Response {
	if v, ok := d.VMs.ByName(name); ok && v.Pol() != nil {
		current := v.Pol()
		det := describe(current, true)
		if sv, ok := d.saved().Get(name); ok && sv.Owner == v.Owner && !sv.Forget {
			if saved, err := policy.Parse([]byte(sv.Policy)); err == nil {
				det.SavedPolicyHash = saved.Hash()
				if det.SavedPolicyHash != det.PolicyHash {
					det.SavedChanges = diffPolicy(current, saved)
				}
			}
		}
		addLive(det, v)
		return helperipc.Response{Info: det}
	}
	if _, up, err := d.helperVM(name); err != nil {
		return helperipc.Response{Error: err.Error()}
	} else if up {
		return helperipc.Response{Error: "the policy of the running VM could not be recovered. Its saved definition can be different"}
	}
	sv, ok := d.saved().Get(name)
	if !ok {
		return helperipc.Response{Error: fmt.Sprintf("no VM called %s", name)}
	}
	p, err := policy.Parse([]byte(sv.Policy))
	if err != nil {
		return helperipc.Response{Error: fmt.Sprintf("the saved policy of %s does not parse: %v", name, err)}
	}
	det := describe(p, false)
	det.SavedPolicyHash = det.PolicyHash
	return helperipc.Response{Info: det}
}

// addLive adds what only the running router knows: the budget counters and
// the recent refusals.
func addLive(d *helperipc.VMDetail, v *router.VM) {
	if x := v.LastStream(); !x.At.IsZero() {
		d.LastStream = &helperipc.DeniedInfo{At: x.At.Unix(), Dest: x.Dest, Reason: x.Reason, Code: x.Code, Kind: x.Kind}
	}
	for _, x := range v.Denials() {
		d.Denied = append(d.Denied, helperipc.DeniedInfo{At: x.At.Unix(), Dest: x.Dest, Reason: x.Reason, Code: x.Code, Kind: x.Kind})
	}
	b := v.Pol().Network.ByteBudget
	if b == nil {
		return
	}
	now := time.Now()
	if t, ok := router.BudgetResets(b.Period, now); ok {
		d.BudgetResets = t.UTC().Format("15:04") + " UTC"
		if b.Period == policy.BudgetDay {
			d.BudgetResets = "Midnight UTC"
		}
	} else {
		d.BudgetResets = "VM start"
	}
	if v.BudgetUncertain() {
		d.BudgetState = "unknown"
		d.Budget = []string{"The daemon restarted, so the used byte budget is unknown. Limited traffic is blocked until the next budget period or until the VM is restarted"}
		return
	}
	used := map[string]router.BudgetUse{}
	for _, u := range v.BudgetUse() {
		used[u.Key] = u
	}
	state := "ok"
	row := func(label, key string) {
		u := used[key]
		for _, dir := range []struct {
			name      string
			used, lim uint64
		}{{"Upload", u.Up, uint64(b.UploadMiB)}, {"Download", u.Down, uint64(b.DownloadMiB)}} {
			if dir.lim == 0 {
				continue
			}
			text := fmt.Sprintf("%s %d of %d MiB", dir.name, dir.used>>20, dir.lim)
			if label != "" {
				text = label + " " + text
			}
			d.Budget = append(d.Budget, text)
			switch {
			case dir.used>>20 >= dir.lim:
				state = "spent"
			case dir.used>>20*10 >= dir.lim*9 && state == "ok":
				state = "near"
			}
		}
	}
	if !b.PerDestination {
		row("", "")
	} else {
		// One budget per rule. Show the busiest few; rules not yet used count 0.
		keys := 0
		for _, u := range v.BudgetUse() {
			if keys == 3 {
				break
			}
			row(u.Key, u.Key)
			keys++
		}
		if keys == 0 {
			d.Budget = append(d.Budget, "None used yet")
		}
	}
	d.BudgetState = state
}

// setting turns an opt-out field into "default", "required" or "off".
func setting(v, required, off string) string {
	switch v {
	case "":
		return "default"
	case required:
		return "required"
	case off:
		return "off"
	}
	return v
}

func ports(ps []int) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ",")
}

// describe boils a policy down to what the dashboard shows. Free text from the
// policy is shown as is; the dashboard cleans it before printing.
func describe(p *policy.Policy, live bool) *helperipc.VMDetail {
	n := p.Network
	d := &helperipc.VMDetail{
		Live:       live,
		PolicyHash: p.Hash(),
		VCPUs:      p.Resources.VCPUs,
		MemoryMiB:  p.Resources.MemoryMiB,
		ScratchMiB: p.Resources.ScratchMiB,
		VaultMiB:   p.Resources.VaultMiB,
		Disk:       p.Boot.Disk,
		MaxPIDs:    p.Resources.MaxPIDs,
		Tier:       string(p.Image.MinTier),
		GPUMode:    string(p.GPU.Mode),
		GPUDevices: gpuShown(p.GPU),
		HostExec:   n.HostExec,

		FullInternet: n.FullInternet(),

		SecureChannel: setting(n.SecureChannel, policy.SecureRequired, policy.SecureOff),
		EndToEnd:      setting(n.EndToEnd, policy.EndToEndRequired, policy.EndToEndOff),
		ScratchEnc:    setting(p.Resources.ScratchEncryption, policy.ScratchEncryptRequired, policy.ScratchEncryptOff),
		VaultSeal:     setting(p.Resources.VaultSeal, "", policy.VaultSealOff),
		BootTPM:       setting(p.Boot.TPM, policy.TPMRequired, policy.TPMOff),
		VRAMWipe:      setting(p.GPU.VRAMWipe, policy.VRAMWipeRequired, policy.VRAMWipeOff),
		Rollback:      setting(p.Image.RollbackProtection, policy.RollbackRequired, policy.RollbackOff),
	}
	for _, v := range p.Volumes {
		d.Volumes = append(d.Volumes, v.Name+" -> "+v.Mount)
	}
	for _, e := range n.Egress {
		dest := e.Host
		if dest == "" {
			dest = e.CIDR
		}
		s := dest + ":" + ports(e.Ports)
		if e.Access == policy.AccessReadOnly {
			s += " (read-only)"
		}
		d.Egress = append(d.Egress, s)
	}
	for _, h := range n.HostServices {
		d.Egress = append(d.Egress, policy.HostDomain+":"+strconv.Itoa(h.Port))
	}
	for _, r := range n.Remote {
		d.Routes = append(d.Routes, r.VM+"."+r.Peer+":"+strconv.Itoa(r.Port))
	}
	for _, r := range n.Routes {
		d.Routes = append(d.Routes, r.To+":"+strconv.Itoa(r.Port))
	}
	for _, l := range n.Listen {
		d.Listen = append(d.Listen, strconv.Itoa(l.Port)+" <- "+strings.Join(l.From, ","))
	}
	for _, s := range n.Secrets {
		if s.Verify {
			d.Secrets = append(d.Secrets, s.Name+" -> "+helperipc.SecretInVM+", real value in "+s.Env)
			continue
		}
		e := s.Name + " -> " + strings.Join(s.Hosts, ",") + " via " + s.Header
		if swappedInVM(s) {
			e += ", sent by the guest agent"
		}
		d.Secrets = append(d.Secrets, e)
	}
	rate := policy.DefaultConnectRate
	if n.ConnectRate != nil {
		rate = *n.ConnectRate
	}
	d.ConnRate = fmt.Sprintf("%d/s burst %d", rate.PerSecond, rate.Burst)
	if len(n.Egress) > 0 && (len(n.Secrets) > 0 || hasReadOnly(n.Egress)) {
		d.InspectRPM = n.InspectRequestsPerMinute
		if d.InspectRPM == 0 {
			d.InspectRPM = policy.DefaultInspectRPM
		}
	}
	return d
}

func hasReadOnly(rs []policy.EgressRule) bool {
	for _, e := range rs {
		if e.Access == policy.AccessReadOnly {
			return true
		}
	}
	return false
}

// gpuShown lists a policy's GPU functions, or names its card when the helper
// picks the functions at start.
func gpuShown(g policy.GPU) []string {
	if g.Card != "" {
		return []string{"card " + g.Card}
	}
	return g.Devices
}

// swappedInVM says that the guest agent, and not the router, puts the value into the
// requests, so the agent holds it. A rule has either VMs or other hosts.
func swappedInVM(s policy.SecretRule) bool {
	return len(s.Hosts) > 0 && strings.HasSuffix(s.Hosts[0], policy.VMDomain) && s.Hosts[0] != policy.HostDomain
}
