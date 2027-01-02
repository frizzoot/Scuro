package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

// errStaleApply refuses an apply whose preview no longer matches the VM.
var errStaleApply = errors.New("the VM or its policy changed after the preview, so nothing was changed. Review the changes again, then apply them")

// liveBase and savedBase name the state an apply preview was computed
// against (helperipc.ApplyResult.Base). A running VM is its instance and the
// policy in force. A stopped VM is its saved definition: its identity, the
// last instance, image, owner and policy text. A VM that stops or starts in
// between gets another base, and so does a VM removed and saved again under
// the same hostname, even with the same settings.
// liveBase names a running VM's state: its instance, the policy in force
// and the policy saved for its next start. An apply saves for the next
// start too, so a change to either refuses an apply bound to the preview.
func liveBase(instance string, p *policy.Policy, saved string) string {
	return baseHash("running", instance, p.Hash(), saved)
}

// savedOf is the saved definition of the running VM name of owner. A saved
// definition of another owner under the same name is not this VM's: it can
// remain when a reconnected VM could not be saved. No caller sees or changes
// it through the running VM, root included.
func (d *Daemon) savedOf(name string, owner int) (SavedVM, bool) {
	if s := d.saved(); s != nil {
		if sv, ok := s.Get(name); ok && sv.Owner == owner {
			return sv, true
		}
	}
	return SavedVM{}, false
}

// savedPolicyText is the policy saved for the next start of the running VM
// name of owner, or "".
func (d *Daemon) savedPolicyText(name string, owner int) string {
	sv, _ := d.savedOf(name, owner)
	return sv.Policy
}

func savedBase(sv SavedVM) string {
	return baseHash("stopped", sv.Definition, sv.Instance, sv.Image, strconv.Itoa(sv.Owner), sv.Policy)
}

func baseHash(parts ...string) string {
	h := sha256.New()
	for _, s := range parts {
		fmt.Fprintf(h, "%d:%s\n", len(s), s)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// checkBase refuses an apply bound to another state than the current one.
func checkBase(expected, current string) error {
	if expected != "" && expected != current {
		return errStaleApply
	}
	return nil
}

// apply replaces the network rules of a running VM. Only the daemon and its
// router enforce them; the helper also retains their recovery record. QEMU
// and the guest are unchanged, so a live change can only alter which connections the router allows. That
// is why everything outside "network" (image, resources, GPU, volumes) must be
// unchanged: those are set up by root when the VM starts and stay that way.
//
// Removing access takes effect at once: open streams the new rules deny are
// closed. Adding a VM-to-VM route still needs both VMs' rules to agree.
//
// With dry set, apply checks the change and reports it, and changes nothing.
// A non-empty expected base refuses the change unless the VM still runs as
// the instance and policy that the preview saw.
func (d *Daemon) apply(uid int, p *policy.Policy, dry bool, expected string) (helperipc.ApplyResult, string, error) {
	v, ok := d.VMs.ByName(p.Name)
	if !ok {
		return helperipc.ApplyResult{}, "", fmt.Errorf("%s is not running. A changed policy for a stopped VM takes effect at its next start", p.Name)
	}
	if err := d.canManage(uid, p.Name); err != nil {
		return helperipc.ApplyResult{}, "", err
	}
	old := v.Pol()
	base := liveBase(v.Instance, old, d.savedPolicyText(p.Name, v.Owner))
	if err := checkBase(expected, base); err != nil {
		return helperipc.ApplyResult{}, "", err
	}
	if err := LiveChangeBlocker(old, p); err != nil {
		return helperipc.ApplyResult{}, "", err
	}
	changes := diffNetwork(&old.Network, &p.Network)
	if len(changes) == 0 {
		return helperipc.ApplyResult{Live: true, Hash: old.Hash(), Base: base}, "no changes: the network rules are the same as the active ones\n", nil
	}
	only := onlyRemoves(&old.Network, &p.Network)
	if dry {
		return helperipc.ApplyResult{Live: true, Changes: changes, Hash: old.Hash(), OnlyRemoves: only, Base: base}, "", nil
	}
	if err := v.ApplyPolicy(p); err != nil {
		return helperipc.ApplyResult{}, "", fmt.Errorf("cannot save the new rules of the running VM: %w", err)
	}
	closed := 0
	if d.Revalidate != nil {
		closed = d.Revalidate()
	}
	d.Log.Info("policy applied", "name", p.Name, "changes", strings.Join(changes, "; "), "closed_streams", closed, "by_uid", uid, "policy", p.Hash())
	var b strings.Builder
	for _, c := range changes {
		b.WriteString("  " + c + "\n")
	}
	if closed > 0 {
		fmt.Fprintf(&b, "  closed %d open connection(s) the new rules no longer allow\n", closed)
	}
	return helperipc.ApplyResult{Live: true, Changes: changes, Closed: closed, Hash: p.Hash(), OnlyRemoves: only}, b.String(), nil
}

// runtimeImage is the image section without image.name. image.name only
// says which image a new VM boots: a VM keeps its image, so a policy applied
// to it later never changes the image, and the name is not compared.
func runtimeImage(i policy.Image) policy.Image {
	i.Name = ""
	return i
}

// sameRules reports whether a and b differ in nothing a VM uses: at most
// in image.name (see runtimeImage).
func sameRules(a, b *policy.Policy) bool {
	ca, cb := *a, *b
	ca.Image, cb.Image = runtimeImage(a.Image), runtimeImage(b.Image)
	return ca.Hash() == cb.Hash()
}

// savedDelta is what a save changes in the policy for the next start.
type savedDelta struct {
	differs     bool // the next start gets other rules than before
	changes     []string
	onlyRemoves bool // established: it takes access away and adds none
}

// savedChange compares the policy that is saved now with the one to keep. It
// never compares with the live policy: the two may be alike while the save adds
// access. now is "" when there is no saved policy to change.
func savedChange(now, keep string) savedDelta {
	if now == "" || now == keep {
		return savedDelta{}
	}
	from, err := policy.Parse([]byte(now))
	to, kerr := policy.Parse([]byte(keep))
	if err != nil || kerr != nil {
		return savedDelta{differs: true, changes: []string{"~ saved policy"}}
	}
	if sameRules(from, to) {
		return savedDelta{}
	}
	out := savedDelta{differs: true, changes: diffNetwork(&from.Network, &to.Network)}
	what := changedOutsideNetwork(from, to)
	if what != "" {
		out.changes = append(out.changes, "~ "+what)
	}
	out.onlyRemoves = what == "" && onlyRemoves(&from.Network, &to.Network)
	return out
}

// changedOutsideNetwork names the first top-level policy field other than
// network that differs, or "" if none does. image.name is not compared (see
// runtimeImage).
func changedOutsideNetwork(a, b *policy.Policy) string {
	ca, cb := *a, *b
	ca.Image, cb.Image = runtimeImage(a.Image), runtimeImage(b.Image)
	ta, va, vb := reflect.TypeOf(ca), reflect.ValueOf(ca), reflect.ValueOf(cb)
	for i := 0; i < ta.NumField(); i++ {
		f := ta.Field(i)
		if f.Name == "Network" {
			continue
		}
		if !reflect.DeepEqual(va.Field(i).Interface(), vb.Field(i).Interface()) {
			return strings.Split(f.Tag.Get("json"), ",")[0]
		}
	}
	return ""
}

type livePolicyChangeError string

func (e livePolicyChangeError) Error() string { return string(e) }

func resourceChanges(old, next policy.Resources) string {
	var changes []string
	for _, v := range []struct {
		name, unit string
		old, next  int
	}{
		{"vCPUs", "", old.VCPUs, next.VCPUs},
		{"memory", " MiB", old.MemoryMiB, next.MemoryMiB},
		{"scratch", " MiB", old.ScratchMiB, next.ScratchMiB},
		{"vault", " MiB", old.VaultMiB, next.VaultMiB},
	} {
		if v.old != v.next {
			changes = append(changes, fmt.Sprintf("%s %d%s → %d%s", v.name, v.old, v.unit, v.next, v.unit))
		}
	}
	return strings.Join(changes, ", ")
}

// NetworkChanges lists how the network rules b differ from a, in the words
// of an apply.
func NetworkChanges(a, b *policy.Network) []string { return diffNetwork(a, b) }

// diffNetwork lists rules added (+) and removed (-), in a stable order.
func diffNetwork(a, b *policy.Network) []string {
	out := networkLines(a, b)
	// Anything else that differs is still a change; never report "no
	// changes" for rules that are not the same (the router reads the live
	// policy for every decision).
	if (len(out) == 0 && !reflect.DeepEqual(a, b)) || unlistedNetwork(a, b) {
		out = append(out, "~ network settings")
	}
	return out
}

// diffPolicy lists every change from a to b for a stopped VM, whose next
// start applies all of it: the network rules, the network settings fixed at
// start, and each changed field outside network.
func diffPolicy(a, b *policy.Policy) []string {
	out := networkLines(&a.Network, &b.Network)
	out = append(out, startNetworkLines(&a.Network, &b.Network)...)
	if unlistedNetwork(&a.Network, &b.Network) {
		out = append(out, "~ network settings")
	}
	if a.Version != b.Version {
		out = append(out, fmt.Sprintf("~ version %d, was %d", b.Version, a.Version))
	}
	out = append(out, fieldLines("image", runtimeImage(a.Image), runtimeImage(b.Image))...)
	out = append(out, fieldLines("resources", a.Resources, b.Resources)...)
	out = append(out, fieldLines("gpu", a.GPU, b.GPU)...)
	out = append(out, fieldLines("boot", a.Boot, b.Boot)...)
	vol := func(vs []policy.Volume) map[string]bool {
		m := map[string]bool{}
		for _, v := range vs {
			m["volume "+v.Name+" at "+v.Mount] = true
		}
		return m
	}
	out = append(out, setLines(vol(a.Volumes), vol(b.Volumes))...)
	if hint := vaultChangeHint(a, b); hint != "" {
		out = append(out, "~ "+hint)
	}
	if len(out) == 0 && !sameRules(a, b) {
		out = append(out, "~ policy settings")
	}
	return out
}

// fieldLines lists the fields of two structs of one type that differ, as
// "~ section.field new, was old" with the JSON field names.
func fieldLines(section string, a, b any) []string {
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	t := va.Type()
	var out []string
	for i := 0; i < t.NumField(); i++ {
		fa, fb := va.Field(i), vb.Field(i)
		if reflect.DeepEqual(fa.Interface(), fb.Interface()) {
			continue
		}
		name := strings.Split(t.Field(i).Tag.Get("json"), ",")[0]
		out = append(out, fmt.Sprintf("~ %s.%s %s, was %s", section, name, fieldText(fb), fieldText(fa)))
	}
	return out
}

func fieldText(v reflect.Value) string {
	if v.IsZero() {
		return "default"
	}
	if v.Kind() == reflect.Slice {
		parts := make([]string, v.Len())
		for i := range parts {
			parts[i] = fmt.Sprint(v.Index(i).Interface())
		}
		return strings.Join(parts, ", ")
	}
	return fmt.Sprint(v.Interface())
}

// setLines lists keys removed (-) and added (+), sorted.
func setLines(a, b map[string]bool) []string {
	var out []string
	for _, sign := range []string{"-", "+"} {
		from, other := a, b
		if sign == "+" {
			from, other = b, a
		}
		var ks []string
		for k := range from {
			if !other[k] {
				ks = append(ks, k)
			}
		}
		sort.Strings(ks)
		for _, k := range ks {
			out = append(out, sign+" "+k)
		}
	}
	return out
}

// startNetworkLines lists the network settings that are fixed when a VM
// starts, so they change only for a stopped VM.
func startNetworkLines(a, b *policy.Network) []string {
	var out []string
	if a.SecureChannel != b.SecureChannel {
		out = append(out, fmt.Sprintf("~ network.secure_channel %s, was %s", orDefault(b.SecureChannel), orDefault(a.SecureChannel)))
	}
	if a.EndToEnd != b.EndToEnd {
		out = append(out, fmt.Sprintf("~ network.end_to_end %s, was %s", orDefault(b.EndToEnd), orDefault(a.EndToEnd)))
	}
	secrets := func(n *policy.Network) map[string]bool {
		m := map[string]bool{}
		for _, s := range n.Secrets {
			k := "secret " + s.Name + " as " + s.Env
			if !s.Verify {
				k += " for " + strings.Join(s.Hosts, ", ") + ", header " + s.Header
			}
			if s.Type != "" {
				k += ", type " + string(s.Type)
			}
			if s.Format != "" {
				k += ", format " + s.Format
			}
			if s.Verify {
				k += ", real value"
			}
			if swappedInVM(s) {
				k += ", sent by the guest agent"
			}
			m[k] = true
		}
		return m
	}
	out = append(out, setLines(secrets(a), secrets(b))...)
	ports := func(n *policy.Network) map[string]bool {
		m := map[string]bool{}
		for _, l := range n.LocalPorts {
			m["local port "+strconv.Itoa(l.Local)+" to "+l.To+":"+strconv.Itoa(l.Port)] = true
		}
		return m
	}
	out = append(out, setLines(ports(a), ports(b))...)
	return out
}

func orDefault(s string) string {
	if s == "" {
		return "default"
	}
	return s
}

// unlistedNetwork reports a difference in a network field that neither
// networkLines nor startNetworkLines describes.
func unlistedNetwork(a, b *policy.Network) bool {
	rest := func(n *policy.Network) policy.Network {
		c := *n
		c.Egress, c.Routes, c.Remote, c.Listen, c.HostServices = nil, nil, nil, nil, nil
		c.HostExec, c.ConnectRate, c.Bandwidth, c.ByteBudget, c.InspectRequestsPerMinute = false, nil, nil, nil, 0
		c.SecureChannel, c.EndToEnd, c.Secrets, c.LocalPorts = "", "", nil, nil
		return c
	}
	ra, rb := rest(a), rest(b)
	return !reflect.DeepEqual(ra, rb)
}

// networkLines describes the network rules and the settings that can change
// while a VM runs.
func networkLines(a, b *policy.Network) []string {
	var out []string
	add := func(sign string, keys map[string]bool, other map[string]bool) {
		var ks []string
		for k := range keys {
			if !other[k] {
				ks = append(ks, k)
			}
		}
		sort.Strings(ks)
		for _, k := range ks {
			out = append(out, sign+" "+k)
		}
	}
	ra, rb := ruleSet(a), ruleSet(b)
	add("-", ra, rb)
	add("+", rb, ra)
	if b.FullInternet() && !a.FullInternet() {
		out = append(out, "~ "+policy.FullInternetNote)
	}
	if a.HostExec != b.HostExec {
		if b.HostExec {
			out = append(out, "~ host commands and file copy on")
		} else {
			out = append(out, "~ host commands and file copy off")
		}
	}
	if !reflect.DeepEqual(a.ConnectRate, b.ConnectRate) {
		if r := b.ConnectRate; r != nil {
			out = append(out, fmt.Sprintf("~ connect rate %d/s, burst %d", r.PerSecond, r.Burst))
		} else {
			out = append(out, "~ connect rate cap removed")
		}
	}
	if !reflect.DeepEqual(a.Bandwidth, b.Bandwidth) {
		out = append(out, "~ bandwidth "+bandwidthText(b.Bandwidth))
	}
	if !reflect.DeepEqual(a.ByteBudget, b.ByteBudget) {
		out = append(out, "~ byte budget "+budgetText(b.ByteBudget))
	}
	if a.InspectRequestsPerMinute != b.InspectRequestsPerMinute {
		n := b.InspectRequestsPerMinute
		if n == 0 {
			n = policy.DefaultInspectRPM
		}
		out = append(out, fmt.Sprintf("~ inspected requests %d/minute per host", n))
	}
	return out
}

func limitText(n int, unit string) string {
	if n == 0 {
		return "unlimited"
	}
	return strconv.Itoa(n) + " " + unit
}

func bandwidthText(b *policy.Bandwidth) string {
	if b == nil {
		return "no cap"
	}
	return fmt.Sprintf("up %s, down %s", limitText(b.UpMbit, "Mbit/s"), limitText(b.DownMbit, "Mbit/s"))
}

func budgetText(b *policy.ByteBudget) string {
	if b == nil {
		return "no cap"
	}
	period := b.Period
	if period == "" {
		period = policy.BudgetRun
	}
	s := fmt.Sprintf("up %s, down %s per %s", limitText(b.UploadMiB, "MiB"), limitText(b.DownloadMiB, "MiB"), period)
	if b.PerDestination {
		s += ", per destination"
	}
	return s
}

// ruleSet flattens rules to one readable string per destination and port.
func ruleSet(n *policy.Network) map[string]bool {
	m := map[string]bool{}
	for _, e := range n.Egress {
		dest := e.Host
		if dest == "" {
			dest = e.CIDR
		}
		note := ""
		if e.Access == policy.AccessReadOnly {
			note += " (read-only)"
		}
		if e.Internal {
			note += " (internal)"
		}
		if e.Protocol != "" && e.Protocol != policy.ProtoTCP {
			note += " (" + string(e.Protocol) + ")"
		}
		for _, p := range e.Ports {
			m["egress to "+dest+":"+strconv.Itoa(p)+note] = true
		}
	}
	for _, h := range n.HostServices {
		addr := h.Address
		if addr == "" {
			addr = "127.0.0.1"
		}
		m["host service on "+addr+":"+strconv.Itoa(h.Port)] = true
	}
	for _, r := range n.Remote {
		m["remote route to "+r.VM+"."+r.Peer+":"+strconv.Itoa(r.Port)] = true
	}
	for _, r := range n.Routes {
		m["route to "+r.To+":"+strconv.Itoa(r.Port)] = true
	}
	for _, l := range n.Listen {
		for _, f := range l.From {
			m["listen on "+strconv.Itoa(l.Port)+" for "+f] = true
		}
	}
	return m
}

// LiveChangeBlocker says why the policy p cannot replace old while the VM runs
// (nil: it can). Only the network rules change live, and not every network
// field: some are fixed when the VM starts. The dashboard asks the same
// question before it offers to apply a policy.
func LiveChangeBlocker(old, p *policy.Policy) error {
	restart := func(reason string) error {
		if hint := vaultChangeHint(old, p); hint != "" {
			reason += ". " + hint
		}
		return livePolicyChangeError(fmt.Sprintf("%s. Stop and start %s with the updated policy saved while it is stopped", reason, p.Name))
	}
	if f := changedOutsideNetwork(old, p); f != "" {
		reason := f + " changed"
		if f == "resources" {
			if changes := resourceChanges(old.Resources, p.Resources); changes != "" {
				reason += " (" + changes + ")"
			}
		}
		return restart(reason)
	}
	if old.Network.SecureChannel != p.Network.SecureChannel {
		return restart("network.secure_channel is fixed when a VM starts")
	}
	if old.Network.EndToEndOn() != p.Network.EndToEndOn() {
		return restart("network.end_to_end is fixed when a VM starts")
	}
	if !reflect.DeepEqual(old.Network.Secrets, p.Network.Secrets) {
		return restart("network.secrets is fixed when a VM starts")
	}
	if !reflect.DeepEqual(old.Network.LocalPorts, p.Network.LocalPorts) {
		return restart("network.local_ports is fixed when a VM starts")
	}
	return nil
}

// onlyRemoves reports whether the network rules b only take access away
// from a: every rule of b is also a rule of a, port by port and source by
// source, and nothing else differs except host commands turned off. Any
// other difference, a changed limit included, counts as possibly adding
// access, so the caller asks.
func onlyRemoves(a, b *policy.Network) bool {
	if b.HostExec && !a.HostExec {
		return false
	}
	rest := func(n *policy.Network) policy.Network {
		c := *n
		c.Egress, c.Routes, c.Remote, c.Listen, c.HostServices, c.HostExec = nil, nil, nil, nil, nil, false
		return c
	}
	if ra, rb := rest(a), rest(b); !reflect.DeepEqual(ra, rb) {
		return false
	}
	have := ruleKeys(a)
	for k := range ruleKeys(b) {
		if !have[k] {
			return false
		}
	}
	return true
}

// ruleKeys gives every grant in n one exact key: an egress rule per port, a
// listen rule per source, and each route and host service whole.
func ruleKeys(n *policy.Network) map[string]bool {
	m := map[string]bool{}
	key := func(kind string, v any) {
		b, err := json.Marshal(v)
		if err != nil {
			b = []byte(fmt.Sprintf("%#v", v))
		}
		m[kind+" "+string(b)] = true
	}
	for _, e := range n.Egress {
		for _, p := range e.Ports {
			one := e
			one.Ports = []int{p}
			key("egress", one)
		}
	}
	for _, l := range n.Listen {
		for _, f := range l.From {
			key("listen", policy.Listen{Port: l.Port, From: []string{f}})
		}
	}
	for _, r := range n.Routes {
		key("route", r)
	}
	for _, r := range n.Remote {
		key("remote", r)
	}
	for _, h := range n.HostServices {
		key("host", h)
	}
	return m
}

// Only boot options measured into the sealed key need a warning. Memory,
// CPU count, vault growth and ordinary route changes do not change PCR 14.
func vaultChangeHint(old, next *policy.Policy) string {
	a, b := old.Resources, next.Resources
	if a.VaultMiB == 0 || a.VaultSeal != "" {
		return ""
	}
	if b.VaultMiB == 0 || b.VaultSeal != "" || next.Boot.TPM == policy.TPMOff {
		return "Keep the original sealed vault and virtual TPM settings to access its data"
	}
	if (a.ScratchMiB > 0) != (b.ScratchMiB > 0) || (a.ScratchMiB > 0 && (a.ScratchEncryption == policy.ScratchEncryptOff) != (b.ScratchEncryption == policy.ScratchEncryptOff)) ||
		!reflect.DeepEqual(old.Volumes, next.Volumes) || old.Network.EndToEndOn() != next.Network.EndToEndOn() ||
		old.Boot.TPM != next.Boot.TPM || old.GPU.Driver != next.GPU.Driver || old.GPU.Mode != next.GPU.Mode || old.GPU.VRAMWipe != next.GPU.VRAMWipe {
		return "Measured boot settings may change. Before starting, review scuro vault upgrade " + next.Name
	}
	return ""
}

// checkSavedPolicy checks the saved copy that an apply to a running VM
// sends with its change (Request.SavedPolicy): it names the same VM, is
// bound to the saved policy it was made from, which has the owner of the
// running VM, and changes only network rules. Call with d.mu held.
func (d *Daemon) checkSavedPolicy(uid int, p *policy.Policy, text, base string) (string, error) {
	v, running := d.VMs.ByName(p.Name)
	if !running {
		return "", fmt.Errorf("%s is not running. A saved copy goes only with a change to a running VM", p.Name)
	}
	if err := d.canManage(uid, p.Name); err != nil {
		return "", err
	}
	sp, err := policy.Parse([]byte(text))
	if err != nil {
		return "", fmt.Errorf("the saved copy sent for %s is not valid: %w", p.Name, err)
	}
	if sp.Name != p.Name {
		return "", fmt.Errorf("the saved copy sent is for %s, not for %s. Nothing was changed", sp.Name, p.Name)
	}
	sv, ok := d.savedOf(p.Name, v.Owner)
	if !ok || base == "" {
		return "", errStaleApply
	}
	if err := checkBase(base, savedBase(sv)); err != nil {
		return "", err
	}
	old, err := policy.Parse([]byte(sv.Policy))
	if err != nil {
		return "", fmt.Errorf("the saved policy of %s cannot be read. Nothing was changed: %w", p.Name, err)
	}
	if f := changedOutsideNetwork(old, sp); f != "" {
		return "", fmt.Errorf("the saved copy sent for %s changes %s. Nothing was changed", p.Name, f)
	}
	return text, nil
}

// applyRequest answers OpApply. Call with d.mu held.
func (d *Daemon) applyRequest(uid int, req helperipc.Request) helperipc.Response {
	fail := func(err error) helperipc.Response { return helperipc.Response{Error: err.Error()} }
	p, err := policy.Parse([]byte(req.Policy))
	if err != nil {
		return fail(err)
	}
	// The policy names the VM it changes. A caller that also names the
	// VM it chose gets a refusal when the two differ, never a change to
	// another VM.
	if req.Name != "" && req.Name != p.Name {
		return fail(fmt.Errorf("the policy sent is for %s, not for the selected VM %s. Nothing was changed", p.Name, req.Name))
	}
	// A stop or restart in progress holds the definition it read. A change
	// now could be undone by the restart, so it waits for the stop to end.
	if !req.DryRun && d.hostStops[p.Name] != 0 {
		return fail(fmt.Errorf("%s has a stop or restart in progress. Nothing was changed. Apply again after it finishes", p.Name))
	}
	// The saved copy of a running VM whose saved rules differ: the
	// caller made the same change to it, so other differences stay.
	var savedText string
	if req.SavedPolicy != "" {
		text, err := d.checkSavedPolicy(uid, p, req.SavedPolicy, req.SavedBase)
		if err != nil {
			return fail(err)
		}
		savedText = text
	}
	// A stopped saved VM keeps the new policy for its next start.
	if _, running := d.VMs.ByName(p.Name); !running {
		if _, saved := d.saved().Get(p.Name); saved {
			res, summary, err := d.applySaved(uid, p, req.Policy, req.DryRun, req.ApplyBase)
			if err != nil {
				return fail(err)
			}
			return helperipc.Response{Log: summary, Apply: &res}
		}
	}
	owner := -1 // of the running VM; apply refuses when there is none
	if v, running := d.VMs.ByName(p.Name); running {
		owner = v.Owner
	}
	res, summary, err := d.apply(uid, p, req.DryRun, req.ApplyBase)
	if err != nil {
		resp := fail(err)
		var change livePolicyChangeError
		if errors.As(err, &change) {
			resp.Apply = &helperipc.ApplyResult{RequiresStop: true}
		}
		return resp
	}
	// Keep the rules in force for the next start of this VM, or the
	// saved copy with the same change.
	keep := req.Policy
	if savedText != "" {
		keep = savedText
	}
	saving := savedChange(d.savedPolicyText(p.Name, owner), keep)
	if req.DryRun {
		// What applying saves for the next start. A live change whose save
		// failed leaves the saved policy behind, and a grant there is asked
		// about even when the live rules already have it.
		if saving.differs {
			res.SavedDiffers, res.SavedChanges, res.SavedOnlyRemoves = true, saving.changes, saving.onlyRemoves
			if !saving.onlyRemoves {
				res.OnlyRemoves = false
			}
		}
		// Whether the change can be saved at all (see the save below).
		if sv, ok := d.saved().Get(p.Name); !ok || sv.Owner != owner {
			res.LiveOnly = true
		}
		return helperipc.Response{Log: summary, Apply: &res}
	}
	sv, ok := d.saved().Get(p.Name)
	res.LiveOnly = !ok || sv.Owner != owner
	if ok && sv.Owner != owner {
		// Another user's definition has the name. It stays as it is,
		// so these rules have nowhere to be saved.
		d.Log.Warn("applied policy not saved: the saved definition has another owner", "name", p.Name, "owner", owner, "saved_owner", sv.Owner)
		res.SaveFailed = true
		summary += "  WARNING: could not save these rules for the next start; the saved definition with this hostname belongs to another user.\n"
	} else if ok && sv.Policy != keep {
		sv.Policy, sv.Saved = keep, 0
		if err := d.saved().Put(sv); err != nil {
			d.Log.Warn("could not save the applied policy for the next start", "name", sv.Name, "err", err)
			// The change is live, but a restart would bring back the old
			// rules, which may be wider. Say so rather than stay quiet.
			res.SaveFailed = true
			summary += "  WARNING: could not save these rules for the next start; a restart will use the old ones. Apply again once the problem is fixed.\n"
		} else {
			res.SavedChanges = saving.changes
		}
	}
	return helperipc.Response{Log: summary, Apply: &res}
}
