package app

import (
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"

	"scuro/internal/credential"
	"scuro/internal/policy"
)

// PolicyChanges describes, in plain words, how policy to differs from
// policy from: one line for each destination, service, credential or
// setting that changes, with what it was and what it becomes. A change to
// one destination, service or credential is one line when the pairing is
// clear, else one line for what goes and one for what comes. Sizes (vCPUs,
// memory, disks) and the name are left out, and so are differences that
// mean the same (a default written out or left out, rules in another
// order). complete is false when the two still differ in a way that no line
// describes; the caller then shows both policies in full.
func PolicyChanges(from, to *policy.Policy) (lines []string, complete bool) {
	d := &differ{}
	d.network(&from.Network, &to.Network)
	d.image(from.Image, to.Image)
	d.boot(from.Boot, to.Boot)
	d.gpu(from.GPU, to.GPU)
	d.volumes(from.Volumes, to.Volumes)
	d.protections(from, to)
	return d.lines, reflect.DeepEqual(unlisted(from), unlisted(to))
}

// HostExecLine is how PolicyChanges names host commands being turned on.
const HostExecLine = "This host may run commands and copy files in the VM."

type differ struct{ lines []string }

func (d *differ) add(format string, args ...any) {
	d.lines = append(d.lines, upperFirst(fmt.Sprintf(format, args...)))
}

// changed adds "<what> changes from <was> to <now>." when the two differ.
func (d *differ) changed(what, was, now string) {
	if was != now {
		d.add("%s changes from %s to %s.", what, was, now)
	}
}

func (d *differ) network(a, b *policy.Network) {
	if a.HostExec != b.HostExec {
		if b.HostExec {
			d.lines = append(d.lines, HostExecLine)
		} else {
			d.add("This host may no longer run commands or copy files in the VM.")
		}
	}
	d.egress(a.Egress, b.Egress)
	d.hostServices(a.HostServices, b.HostServices)
	d.localPorts(a.LocalPorts, b.LocalPorts)
	d.listen(a.Listen, b.Listen)
	d.routes(a, b)
	d.secrets(a.Secrets, b.Secrets)
	d.changed("The connection limit", rateText(a.ConnectRate), rateText(b.ConnectRate))
	d.changed("The speed limit", bandwidthText(a.Bandwidth), bandwidthText(b.Bandwidth))
	d.changed("The data limit", budgetText(a.ByteBudget), budgetText(b.ByteBudget))
	if ia, ib := inspectRPM(a), inspectRPM(b); ia != ib {
		d.add("The request limit for read-only sites changes from %d to %d requests per minute to each site.", ia, ib)
	}
}

type egressKey struct {
	dest string
	port int
}

// egressAccess maps each destination and port to its access. When a full
// and a read-only rule both match, the full rule wins, as in the router.
func egressAccess(rules []policy.EgressRule) map[egressKey]string {
	m := map[egressKey]string{}
	for _, e := range rules {
		dest := destText(e)
		for _, p := range e.Ports {
			k := egressKey{dest, p}
			if e.Access != policy.AccessReadOnly || m[k] == "" {
				m[k] = accessText(e.Access)
			}
		}
	}
	return m
}

func destText(e policy.EgressRule) string {
	dest := e.Host
	if e.CIDR != "" {
		dest = e.CIDR
	}
	switch {
	case dest == policy.AnyHost:
		dest = anySite
	case strings.HasPrefix(dest, "*."):
		dest = "any site under " + dest[2:]
	}
	if e.Internal {
		dest += " (private network)"
	}
	if e.Protocol != "" && e.Protocol != policy.ProtoTCP {
		dest += " (" + string(e.Protocol) + ")"
	}
	return dest
}

func accessText(access string) string {
	if access == policy.AccessReadOnly {
		return "read-only"
	}
	return "full"
}

const sendsData = " Programs in the VM can send data there."

// sendsTo follows a line that gives full access to dest.
func sendsTo(dest string) string {
	if dest == anySite {
		return " " + policy.FullInternetNote + "."
	}
	return sendsData
}

// anySite is how a policy's rows and changes name policy.AnyHost.
const anySite = "any public site"

func (d *differ) egress(ra, rb []policy.EgressRule) {
	a, b := egressAccess(ra), egressAccess(rb)
	type change struct{ dest, was, now string }
	ports := map[change][]int{}
	for k, now := range b {
		if was := a[k]; was != now {
			ports[change{k.dest, was, now}] = append(ports[change{k.dest, was, now}], k.port)
		}
	}
	for k, was := range a {
		if _, ok := b[k]; !ok {
			ports[change{k.dest, was, ""}] = append(ports[change{k.dest, was, ""}], k.port)
		}
	}
	var changes []change
	for c, ps := range ports {
		sort.Ints(ps)
		changes = append(changes, c)
	}
	sort.Slice(changes, func(i, j int) bool {
		ci, cj := changes[i], changes[j]
		if ci.dest != cj.dest {
			return ci.dest < cj.dest
		}
		return ports[ci][0] < ports[cj][0]
	})
	for _, c := range changes {
		on := portList(ports[c])
		switch {
		case c.was == "" && c.now == "full":
			d.add("Adds full access to %s on %s.%s", c.dest, on, sendsTo(c.dest))
		case c.was == "":
			d.add("Adds %s access to %s on %s.", c.now, c.dest, on)
		case c.now == "":
			d.add("Removes %s access to %s on %s.", c.was, c.dest, on)
		case c.now == "full":
			d.add("Access to %s on %s changes from %s to full.%s", c.dest, on, c.was, sendsTo(c.dest))
		default:
			d.add("Access to %s on %s changes from %s to %s.", c.dest, on, c.was, c.now)
		}
	}
}

func (d *differ) hostServices(sa, sb []policy.HostService) {
	addrs := func(ss []policy.HostService) map[int]string {
		m := map[int]string{}
		for _, s := range ss {
			addr := s.Address
			if addr == "" {
				addr = "127.0.0.1"
			}
			m[s.Port] = joinSorted(m[s.Port], addr)
		}
		return m
	}
	a, b := addrs(sa), addrs(sb)
	for _, port := range unionKeys(a, b) {
		was, inA := a[port]
		now, inB := b[port]
		switch {
		case !inA:
			d.add("Adds the host service at %s:%d, which the VM reaches as %s:%d.", now, port, policy.HostDomain, port)
		case !inB:
			d.add("Removes the host service at %s:%d.", was, port)
		default:
			d.changed(fmt.Sprintf("Host service on port %d", port), was, now)
		}
	}
}

func (d *differ) localPorts(la, lb []policy.LocalPort) {
	targets := func(ls []policy.LocalPort) map[int]string {
		m := map[int]string{}
		for _, l := range ls {
			to := "the VM " + l.To
			if l.To == policy.PeerHost {
				to = policy.HostDomain
			}
			m[l.Local] = joinSorted(m[l.Local], to+", port "+strconv.Itoa(l.Port))
		}
		return m
	}
	a, b := targets(la), targets(lb)
	for _, local := range unionKeys(a, b) {
		was, inA := a[local]
		now, inB := b[local]
		switch {
		case !inA:
			d.add("Adds local port %d in the VM, leading to %s.", local, now)
		case !inB:
			d.add("Removes local port %d in the VM, which led to %s.", local, was)
		case was != now:
			d.add("Local port %d in the VM leads to %s in place of %s.", local, now, was)
		}
	}
}

func fromText(from string) string {
	if from == policy.PeerHost {
		return "the host"
	}
	if peer, vm, ok := policy.SplitRemoteFrom(from); ok {
		return "the VM " + vm + " on the paired host " + peer
	}
	return "the VM " + from
}

func (d *differ) listen(la, lb []policy.Listen) {
	sources := func(ls []policy.Listen) map[int][]string {
		m := map[int][]string{}
		for _, l := range ls {
			for _, f := range l.From {
				if !slices.Contains(m[l.Port], f) {
					m[l.Port] = append(m[l.Port], f)
				}
			}
		}
		return m
	}
	a, b := sources(la), sources(lb)
	for _, port := range unionKeys(a, b) {
		var opened, closed []string
		for _, f := range b[port] {
			if !slices.Contains(a[port], f) {
				opened = append(opened, fromText(f))
			}
		}
		for _, f := range a[port] {
			if !slices.Contains(b[port], f) {
				closed = append(closed, fromText(f))
			}
		}
		sort.Strings(opened)
		sort.Strings(closed)
		if len(opened) > 0 {
			d.add("Port %d opens to %s.", port, joinAnd(opened))
		}
		if len(closed) > 0 {
			d.add("Port %d no longer opens to %s.", port, joinAnd(closed))
		}
	}
}

// routes describes the VMs, here and on paired hosts, this VM may reach.
func (d *differ) routes(a, b *policy.Network) {
	set := func(n *policy.Network) map[string][]int {
		m := map[string][]int{}
		for _, r := range n.Routes {
			m["the VM "+r.To] = append(m["the VM "+r.To], r.Port)
		}
		for _, r := range n.Remote {
			k := "the VM " + r.VM + " on the paired host " + r.Peer
			m[k] = append(m[k], r.Port)
		}
		return m
	}
	ma, mb := set(a), set(b)
	for _, vm := range unionKeys(ma, mb) {
		var gained, lost []int
		for _, p := range mb[vm] {
			if !slices.Contains(ma[vm], p) {
				gained = append(gained, p)
			}
		}
		for _, p := range ma[vm] {
			if !slices.Contains(mb[vm], p) {
				lost = append(lost, p)
			}
		}
		sort.Ints(gained)
		sort.Ints(lost)
		if len(gained) > 0 {
			d.add("Reaches %s on %s.", vm, portList(gained))
		}
		if len(lost) > 0 {
			d.add("No longer reaches %s on %s.", vm, portList(lost))
		}
	}
}

func kindText(k credential.Kind) string {
	if k == "" {
		return "a General or API key credential"
	}
	return "a " + k.Label() + " credential"
}

// secretText says where a credential goes. It never holds the value, which
// a policy does not have.
func secretText(s policy.SecretRule) string {
	if s.Verify {
		return "its real value is in " + s.Env + " in the VM"
	}
	t := "the VM holds a placeholder in " + s.Env + ", and the real value is sent only to " + joinAnd(sortedCopy(s.Hosts)) + ", in the " + s.Header + " header"
	if s.Format != "" {
		t += " as " + strconv.Quote(s.Format)
	}
	return t
}

func (d *differ) secrets(sa, sb []policy.SecretRule) {
	count := func(ss []policy.SecretRule) map[string]int {
		m := map[string]int{}
		for _, s := range ss {
			m[s.Name]++
		}
		return m
	}
	ca, cb := count(sa), count(sb)
	// A name listed once on each side is the same credential. Any other
	// entry that differs is named as removed or added in full.
	paired := func(name string) bool { return ca[name] == 1 && cb[name] == 1 }
	for _, s := range sa {
		if paired(s.Name) || slices.ContainsFunc(sb, func(o policy.SecretRule) bool { return sameSecret(s, o) }) {
			continue
		}
		d.add("Removes the credential %s: %s.", s.Name, secretText(s))
	}
	for _, s := range sb {
		if paired(s.Name) {
			i := slices.IndexFunc(sa, func(o policy.SecretRule) bool { return o.Name == s.Name })
			d.secret(sa[i], s)
			continue
		}
		if slices.ContainsFunc(sa, func(o policy.SecretRule) bool { return sameSecret(s, o) }) {
			continue
		}
		d.add("Adds the credential %s, %s: %s.", s.Name, kindText(s.Type), secretText(s))
	}
}

func sameSecret(a, b policy.SecretRule) bool {
	a.Hosts, b.Hosts = sortedCopy(a.Hosts), sortedCopy(b.Hosts)
	return reflect.DeepEqual(a, b)
}

// secret describes the changes to one credential: who holds it, who it is
// sent to and how, each on its own line.
func (d *differ) secret(a, b policy.SecretRule) {
	name := b.Name
	if a.Type != b.Type {
		d.add("The credential %s must be %s in place of %s.", name, kindText(b.Type), kindText(a.Type))
	}
	if a.Verify != b.Verify {
		if b.Verify {
			d.add("The credential %s changes from a placeholder to its real value, in %s in the VM. Programs in the VM can read it.", name, b.Env)
		} else {
			d.add("The credential %s changes from its real value in the VM to a placeholder: %s.", name, secretText(b))
		}
		return
	}
	if a.Env != b.Env {
		d.add("The credential %s is held in %s in place of %s.", name, b.Env, a.Env)
	}
	if b.Verify {
		return // hosts, header and format are empty for the receiving side
	}
	var gained, lost []string
	for _, h := range b.Hosts {
		if !slices.Contains(a.Hosts, h) {
			gained = append(gained, h)
		}
	}
	for _, h := range a.Hosts {
		if !slices.Contains(b.Hosts, h) {
			lost = append(lost, h)
		}
	}
	sort.Strings(gained)
	sort.Strings(lost)
	if len(gained) > 0 {
		d.add("The credential %s may also be sent to %s.", name, joinAnd(gained))
	}
	if len(lost) > 0 {
		d.add("The credential %s is no longer sent to %s.", name, joinAnd(lost))
	}
	if a.Header != b.Header {
		d.add("The credential %s is sent in the %s header in place of %s.", name, b.Header, a.Header)
	}
	if a.Format != b.Format {
		d.add("The header format of the credential %s changes from %s to %s.", name, formatText(a.Format), formatText(b.Format))
	}
}

func formatText(f string) string {
	if f == "" {
		return "none (only the placeholder is replaced)"
	}
	return strconv.Quote(f)
}

func rateText(r *policy.Rate) string {
	if r == nil {
		r = &policy.DefaultConnectRate
	}
	return fmt.Sprintf("%d per second, bursts of %d", r.PerSecond, r.Burst)
}

func limitText(n int, unit, dir string) string {
	if n == 0 {
		return "no limit " + dir
	}
	return strconv.Itoa(n) + " " + unit + " " + dir
}

func bandwidthText(b *policy.Bandwidth) string {
	if b == nil || (b.UpMbit == 0 && b.DownMbit == 0) {
		return "no limit"
	}
	return limitText(b.UpMbit, "Mbit/s", "out") + ", " + limitText(b.DownMbit, "Mbit/s", "in")
}

func budgetText(b *policy.ByteBudget) string {
	if b == nil || (b.UploadMiB == 0 && b.DownloadMiB == 0) {
		return "no limit"
	}
	period := b.Period
	if period == "" {
		period = policy.BudgetRun
	}
	t := limitText(b.UploadMiB, "MiB", "out") + ", " + limitText(b.DownloadMiB, "MiB", "in") + " per " + period
	if b.PerDestination {
		t += ", for each destination"
	}
	return t
}

func inspectRPM(n *policy.Network) int {
	if n.InspectRequestsPerMinute == 0 {
		return policy.DefaultInspectRPM
	}
	return n.InspectRequestsPerMinute
}

func tierText(t policy.Tier) string {
	switch t {
	case policy.TierNative:
		return "signed images only"
	case policy.TierOCI:
		return "signed images, or container images allowed by their digest"
	case policy.TierFullVM:
		return "images allowed by their hash"
	}
	return string(t)
}

func (d *differ) image(a, b policy.Image) {
	name := func(n string) string {
		if n == "" {
			return "the image named like the policy"
		}
		return n
	}
	d.changed("The image", name(a.Name), name(b.Name))
	if a.MinTier != b.MinTier {
		line := fmt.Sprintf("The image rule changes from %s to %s.", tierText(a.MinTier), tierText(b.MinTier))
		if !b.MinTier.AtLeast(a.MinTier) {
			line += " Images with a weaker check can then start."
		}
		d.add("%s", line)
	}
	switch {
	case len(a.Digests) > 0 && len(b.Digests) == 0:
		d.add("Removes the list of allowed images, so any image that meets the image rule can start.")
	default:
		for _, p := range a.Digests {
			if !slices.Contains(b.Digests, p) {
				d.add("The image %s is no longer allowed.", shortDigest(p))
			}
		}
		for _, p := range b.Digests {
			if !slices.Contains(a.Digests, p) {
				d.add("The image %s is allowed.", shortDigest(p))
			}
		}
	}
}

func (d *differ) boot(a, b policy.Boot) {
	disk := func(s string) string {
		if s == policy.DiskEphemeral {
			return "a fresh copy for each run"
		}
		return "kept between runs"
	}
	kernel := func(s string) string {
		if s == "" {
			return "the kernel of the image"
		}
		return "the " + strings.ToUpper(s) + " kernel"
	}
	d.changed("The VM's disk", disk(a.Disk), disk(b.Disk))
	d.changed("The kernel", kernel(a.Kernel), kernel(b.Kernel))
}

func gpuText(g policy.GPU) string {
	if g.Mode != policy.GPUVFIO {
		return ""
	}
	switch {
	case g.Card == policy.GPUCardAuto:
		return "the host's card"
	case g.Card != "":
		return "the card " + g.Card
	}
	return "the devices " + strings.Join(sortedCopy(g.Devices), ", ")
}

func (d *differ) gpu(a, b policy.GPU) {
	was, now := gpuText(a), gpuText(b)
	switch {
	case was == now:
	case was == "":
		d.add("Takes a GPU: %s.", now)
	case now == "":
		d.add("No longer takes a GPU.")
	default:
		d.add("The GPU changes from %s to %s.", was, now)
	}
	driver := func(s string) string {
		if s == "" {
			return "none"
		}
		return s
	}
	d.changed("The GPU driver", driver(a.Driver), driver(b.Driver))
}

func (d *differ) volumes(va, vb []policy.Volume) {
	names := func(vs []policy.Volume) map[string]string {
		m := map[string]string{}
		for _, v := range vs {
			m[v.Mount] = joinSorted(m[v.Mount], v.Name)
		}
		return m
	}
	a, b := names(va), names(vb)
	for _, mount := range unionKeys(a, b) {
		was, inA := a[mount]
		now, inB := b[mount]
		switch {
		case !inA:
			d.add("Mounts the volume %s at %s, read only.", now, mount)
		case !inB:
			d.add("No longer mounts the volume %s at %s.", was, mount)
		default:
			d.changed("The volume at "+mount, was, now)
		}
	}
}

func (d *differ) protections(a, b *policy.Policy) {
	for _, s := range []struct{ name, was, now string }{
		{"the secure channel", a.Network.SecureChannel, b.Network.SecureChannel},
		{"end-to-end encryption between VMs", e2e(a.Network.EndToEnd), e2e(b.Network.EndToEnd)},
		{"scratch encryption", a.Resources.ScratchEncryption, b.Resources.ScratchEncryption},
		{"vault sealing", a.Resources.VaultSeal, b.Resources.VaultSeal},
		{"rollback protection", a.Image.RollbackProtection, b.Image.RollbackProtection},
		{"disk verification", a.Image.DiskVerify, b.Image.DiskVerify},
		{"the VRAM wipe", a.GPU.VRAMWipe, b.GPU.VRAMWipe},
		{"the boot TPM", a.Boot.TPM, b.Boot.TPM},
	} {
		switch {
		case s.was == s.now:
		case s.now == "off_insecure":
			d.add("Switches off %s (insecure).", s.name)
		default:
			d.changed(s.name, protectionText(s.was), protectionText(s.now))
		}
	}
}

// e2e: end-to-end encryption left out is the same as required.
func e2e(s string) string {
	if s == policy.EndToEndRequired {
		return ""
	}
	return s
}

func protectionText(s string) string {
	switch s {
	case "":
		return "on"
	case "off_insecure":
		return "off"
	}
	return s
}

// unlisted is p without the fields PolicyChanges describes or leaves out on
// purpose, field by field, so a field added to the schema later stays in it
// until it is described.
func unlisted(p *policy.Policy) policy.Policy {
	c := *p
	c.Name = ""
	i := &c.Image
	i.Name, i.MinTier, i.Digests, i.RollbackProtection, i.DiskVerify = "", "", nil, "", ""
	r := &c.Resources
	r.VCPUs, r.MemoryMiB, r.ScratchMiB, r.VaultMiB, r.MaxPIDs = 0, 0, 0, 0, 0
	r.ScratchEncryption, r.VaultSeal = "", ""
	g := &c.GPU
	g.Mode, g.Devices, g.Card, g.VRAMWipe, g.Driver = "", nil, "", "", ""
	c.Volumes = nil
	b := &c.Boot
	b.TPM, b.Disk, b.Kernel = "", "", ""
	n := &c.Network
	n.Egress, n.Routes, n.Remote, n.Listen, n.HostExec = nil, nil, nil, nil, false
	n.ConnectRate, n.SecureChannel, n.EndToEnd, n.InspectRequestsPerMinute = nil, "", "", 0
	n.Bandwidth, n.ByteBudget, n.Secrets, n.HostServices, n.LocalPorts = nil, nil, nil, nil, nil
	return c
}

func upperFirst(s string) string {
	if s != "" && s[0] >= 'a' && s[0] <= 'z' {
		return string(s[0]-'a'+'A') + s[1:]
	}
	return s
}

func sortedCopy(s []string) []string {
	c := slices.Clone(s)
	sort.Strings(c)
	return c
}

// joinSorted adds v to a list kept as sorted text. Only an invalid policy
// lists one port or mount twice, so the list is almost always one entry.
func joinSorted(list, v string) string {
	if list == "" {
		return v
	}
	return strings.Join(sortedCopy(append(strings.Split(list, "; "), v)), "; ")
}

func joinAnd(items []string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

func unionKeys[K int | string, V any](a, b map[K]V) []K {
	var ks []K
	for k := range a {
		ks = append(ks, k)
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			ks = append(ks, k)
		}
	}
	slices.Sort(ks)
	return ks
}

// policyDiffCells bounds the table of a line-by-line comparison, its extra
// row and column included: 262,144 cells, 1 MiB of int32. Two policies near
// the size limit could otherwise ask for hundreds of MiB.
const policyDiffCells = 1 << 18

// PolicyTextDiff compares two policy texts line by line: unchanged lines
// start with two spaces, removed lines with "- " and added lines with "+ ".
// With context 0 or more, runs of unchanged lines further than context
// lines from a change are cut to "  ..."; below 0 every line is kept. Nil
// when the texts are the same.
func PolicyTextDiff(from, to []byte, context int) []string {
	lines, _ := PolicyTextCompare(from, to, context)
	return lines
}

// PolicyTextCompare is PolicyTextDiff, and also reports whether the change
// was too large to match line by line. Then the lines that are the same at
// the start and the end are kept as they are, and everything between them
// is shown as removed and then added, so every changed line is still shown.
func PolicyTextCompare(from, to []byte, context int) (lines []string, block bool) {
	ta := strings.TrimRight(string(from), "\n")
	tb := strings.TrimRight(string(to), "\n")
	if ta == tb {
		return nil, false
	}
	a := strings.Split(ta, "\n")
	b := strings.Split(tb, "\n")
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		suf++
	}
	all := make([]string, 0, len(a)+len(b)-pre-suf)
	for _, l := range a[:pre] {
		all = append(all, "  "+l)
	}
	var mid []string
	mid, block = diffLines(a[pre:len(a)-suf], b[pre:len(b)-suf])
	all = append(all, mid...)
	for _, l := range a[len(a)-suf:] {
		all = append(all, "  "+l)
	}
	if context < 0 {
		return all, block
	}
	near := make([]bool, len(all))
	for k, l := range all {
		if l[0] != ' ' {
			for c := max(k-context, 0); c <= min(k+context, len(all)-1); c++ {
				near[c] = true
			}
		}
	}
	var out []string
	for k, l := range all {
		switch {
		case near[k]:
			out = append(out, l)
		case len(out) == 0 || out[len(out)-1] != "  ...":
			out = append(out, "  ...")
		}
	}
	return out, block
}

// diffLines matches a against b by their longest common subsequence while
// its table fits in policyDiffCells. Above that, a is removed and b added
// as one block, which costs no table at all.
func diffLines(a, b []string) (out []string, block bool) {
	if len(a) > 0 && len(b) > 0 && len(a)+1 > policyDiffCells/(len(b)+1) {
		block = true
	}
	if block || len(a) == 0 || len(b) == 0 {
		for _, l := range a {
			out = append(out, "- "+l)
		}
		for _, l := range b {
			out = append(out, "+ "+l)
		}
		return out, block
	}
	w := len(b) + 1
	lcs := make([]int32, (len(a)+1)*w)
	at := func(i, j int) int32 { return lcs[i*w+j] }
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i*w+j] = at(i+1, j+1) + 1
			} else {
				lcs[i*w+j] = max(at(i+1, j), at(i, j+1))
			}
		}
	}
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			out = append(out, "  "+a[i])
			i, j = i+1, j+1
		case i < len(a) && (j == len(b) || at(i+1, j) >= at(i, j+1)):
			out = append(out, "- "+a[i])
			i++
		default:
			out = append(out, "+ "+b[j])
			j++
		}
	}
	return out, false
}
