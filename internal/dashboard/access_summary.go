package dashboard

import (
	"fmt"
	"strings"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// accessSummary is the first block of the Reach section: what the VM may
// reach and what may reach it, in one row per kind of access. It names
// destinations, VMs, storage and credentials, never their contents, and
// gives no overall verdict: each row is a fact of the policy shown. A row
// that the dashboard cannot know yet says so.
func (m *dashModel) accessSummary(pg *detailPage, v helperipc.VMInfo, d *helperipc.VMDetail) {
	var rows [][]tcell
	add := func(kind, value, style, note string) {
		rows = append(rows, []tcell{{kind, term.AnsiBold}, {value, style}, {note, term.AnsiDim}})
	}

	// Outbound: the destinations, by name. A read-only rule still sends
	// what a request carries in its address and headers.
	rules := egressRules(d.Egress)
	switch {
	case len(rules) == 0:
		add("Outbound", "None", term.AnsiDim, "No Internet destinations allowed")
	case d.FullInternet:
		add("Outbound", "Full Internet", term.AnsiYellow, "This VM can send data to any site")
	default:
		var names []string
		anyWeb, readOnly := false, false
		for _, r := range rules {
			if r.dest == policy.AnyHost {
				anyWeb = true
			} else {
				names = append(names, term.Clean(r.dest))
			}
			readOnly = readOnly || r.readOnly
		}
		value := counted(len(rules), "destination", "destinations")
		if anyWeb {
			value = "Any website"
		}
		note := strings.Join(names, ", ")
		if readOnly {
			// Ahead of the names, which the table below shows too.
			note = "A read-only rule still sends data in request addresses and headers"
		}
		add("Outbound", value, "", note)
	}

	// VM routes: the other VMs this one may open, as the policy names them.
	// Whether each route works also needs the other VM's rules: the
	// Network screen checks both.
	if len(d.Routes) == 0 {
		add("VM Routes", "None", term.AnsiDim, "")
	} else {
		names := make([]string, len(d.Routes))
		for i, r := range d.Routes {
			names[i] = term.Clean(r)
		}
		add("VM Routes", counted(len(d.Routes), "route", "routes"), "", strings.Join(names, ", "))
	}

	// Incoming: this host's ports, and the VMs whose routes reach this one.
	var from []string
	for _, l := range d.Listen {
		port, who, _ := strings.Cut(l, " <- ")
		for _, w := range strings.Split(who, ",") {
			w = strings.TrimSpace(w)
			if w != "" && w != policy.PeerHost {
				from = append(from, term.Clean(w)+" on port "+term.Clean(port))
			}
		}
	}
	switch {
	case len(v.HostPorts) > 0 && len(from) > 0:
		add("Incoming", "This host and "+counted(len(from), "VM route", "VM routes"), "", hostPortsText(v.HostPorts)+". "+strings.Join(from, ", "))
	case len(v.HostPorts) > 0:
		add("Incoming", "This host only", "", hostPortsText(v.HostPorts))
	case len(from) > 0:
		add("Incoming", counted(len(from), "VM route", "VM routes"), "", strings.Join(from, ", "))
	default:
		add("Incoming", "None", term.AnsiDim, "No connection can reach the VM")
	}

	// Host commands: scuro exec and file copies from this host.
	if d.HostExec {
		add("Host Exec", "Allowed", term.AnsiYellow, "This host may run commands in the VM and copy files. "+m.execIdentity(v.Image))
	} else {
		add("Host Exec", "Not Allowed", term.AnsiDim, "")
	}

	// Storage: what stays and what a stop clears. An imported disk image
	// boots from a disk of its own, which a vault does not describe.
	var store, notes []string
	imported, known := m.imageBoot(v.Image)
	switch {
	case imported && d.Disk == policy.DiskEphemeral:
		store = append(store, "Disk Copy")
		notes = append(notes, "Each start uses a fresh copy of the imported disk. A stop deletes the copy")
	case imported:
		store = append(store, "Imported Disk")
		notes = append(notes, "The imported disk keeps changes after a stop")
	}
	if d.VaultMiB > 0 {
		store = append(store, term.SizeMiB(d.VaultMiB)+" Vault")
		notes = append(notes, "The vault stays after a stop, and after the VM is removed")
	}
	if d.ScratchMiB > 0 {
		store = append(store, term.SizeMiB(d.ScratchMiB)+" Scratch")
		notes = append(notes, "A stop clears the scratch disk")
	}
	for _, vol := range d.Volumes {
		name, _, _ := strings.Cut(vol, " -> ")
		store = append(store, term.Clean(name))
	}
	switch {
	case len(store) == 0 && !known:
		add("Storage", "Unknown", term.AnsiYellow, "The image is not listed yet, so what a stop keeps is not known")
	case len(store) == 0:
		add("Storage", "None", term.AnsiDim, "No files stay after a stop")
	default:
		add("Storage", strings.Join(store, " · "), "", strings.Join(notes, ". "))
	}

	// Credentials: names and where the router sends them.
	if len(d.Secrets) == 0 {
		add("Credentials", "None", term.AnsiDim, "")
	} else {
		var names, to, note []string
		routed := 0 // secrets that only the router holds
		for _, s := range d.Secrets {
			cred, _, _ := strings.Cut(s, " -> ")
			names = append(names, term.Clean(cred))
			hosts, text := secretHolder(s)
			if hosts != "" {
				routed++
			}
			to, note = append(to, hosts), append(note, text)
		}
		text := strings.Join(note, ". ")
		if routed == len(d.Secrets) {
			text = "Sent to " + strings.Join(to, ", ") + " by the router. The VM never holds them"
		}
		add("Credentials", strings.Join(names, ", "), "", text)
	}

	// What changes at the next start, and what is not known.
	switch {
	case !d.Live:
		add("On Start", "Saved Policy", term.AnsiDim, "The VM is not running. These rules apply at its next start")
	case len(d.SavedChanges) > 0:
		add("On Restart", counted(len(d.SavedChanges), "change", "changes"), term.AnsiYellow, term.Clean(strings.Join(d.SavedChanges, ". ")))
	case d.SavedPolicyHash == "" || d.PolicyHash == "":
		add("On Restart", "Unknown", term.AnsiYellow, "Saved policy unavailable for comparison")
	case d.SavedPolicyHash == d.PolicyHash:
		add("On Restart", "No Change", term.AnsiDim, "The saved policy matches the running one")
	default:
		add("On Restart", "Changed", term.AnsiYellow, "The saved policy differs from the running one")
	}
	var unknown []string
	if !m.netLoaded {
		unknown = append(unknown, "Routes need the other VMs' rules, which are being read")
	}
	if d.BudgetState == "unknown" {
		unknown = append(unknown, "The byte budget used before a recovery")
	}
	if len(unknown) > 0 {
		add("Unknown", counted(len(unknown), "fact", "facts"), term.AnsiYellow, strings.Join(unknown, ". "))
	}
	pg.table([]tcol{{head: "ACCESS"}, {head: "NOW"}, {head: "DETAILS", drop: 1, last: true}}, rows)
}

// counted is "1 change" or "3 changes".
func counted(n int, one, many string) string {
	return fmt.Sprintf("%d %s", n, term.Plural(n, one, many))
}

// hostPortsText names the ports this host may open: "Port 22 from this host".
func hostPortsText(ports []int) string {
	ps := make([]string, len(ports))
	for i, p := range ports {
		ps[i] = fmt.Sprint(p)
	}
	return term.Plural(len(ports), "Port", "Ports") + " " + strings.Join(ps, ", ") + " from this host"
}

// imageBoot reports whether the installed image name is an imported disk
// image, and whether the dashboard knows the image at all.
func (m *dashModel) imageBoot(name string) (imported, known bool) {
	if m.stor == nil {
		return false, false
	}
	for _, im := range m.stor.Images {
		if im.Name == name {
			return im.Boot == "disk", true
		}
	}
	return false, false
}

// execIdentity says who host commands and agent file copies run as in a VM
// of image, from the image's signed manifest: a machine whose root is its
// vault runs them as root, any other image as its workload user. An image
// the list does not hold is described as unknown, never guessed from its
// name.
func (m *dashModel) execIdentity(image string) string {
	if m.stor != nil {
		for _, im := range m.stor.Images {
			if im.Name != image {
				continue
			}
			if im.NeedsVault {
				return "On the " + term.Clean(image) + " image they run as root in the VM. SSH logs in as the login user"
			}
			return "They run as the workload's unprivileged user"
		}
	}
	return "Their privileges depend on the image"
}

// secretHolder says in a sentence where the real value of one entry of
// VMDetail.Secrets is. The daemon of v0.1.0-alpha.1 writes an entry without a host for
// a secret that the VM checks itself. routed is empty unless only the router holds it.
func secretHolder(entry string) (routed, text string) {
	name, rest, _ := strings.Cut(entry, " -> ")
	name = term.Clean(name)
	hosts, _, _ := strings.Cut(rest, " via ")
	if strings.HasPrefix(hosts, helperipc.SecretInVM+",") {
		return "", "The VM holds the real value of " + name
	}
	inVM, all := 0, strings.Split(hosts, ",")
	for i, h := range all {
		h = strings.TrimSpace(h)
		if h == "" || strings.ContainsAny(h, " \t") {
			return "", "Scuro cannot tell if the VM holds the real value of " + name
		}
		if strings.HasSuffix(h, policy.VMDomain) && h != policy.HostDomain {
			inVM++
		}
		all[i] = term.Clean(h)
	}
	if inVM > 0 { // a policy cannot mix VMs with other hosts
		return "", "The guest agent of the VM holds the real value of " + name + " and sends it to " + strings.Join(all, ", ")
	}
	routed = strings.Join(all, ", ")
	return routed, "The router sends " + name + " to " + routed + ", and the VM never holds it"
}
