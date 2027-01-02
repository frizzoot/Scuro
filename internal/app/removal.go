package app

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// RemovalReview is what removing a saved VM takes away and what it leaves,
// read before anything is removed. scuro rm shows it before its question
// and as rm -dry-run, and the dashboard shows it in its question. A list
// that could not be read makes its row Unknown, never None.
type RemovalReview struct {
	Name, Label, Image string
	State              string // the VM's state; "" when no saved VM has the name
	Definition         string // the saved definition reviewed: the removal acts on it only
	Instance           string // the running boot, or a stopped VM's last boot: what rm -instance compares
	VMsUnknown         bool
	Projects           []string // personal projects that list the VM
	ProjectsUnknown    bool     // a project could not be read: it may list the VM
	ProjectIssues      []string // why a project could not be read
	Vault              *helperipc.VaultInfo
	VaultsUnknown      bool
	Disk               *helperipc.DiskInfo
	DisksUnknown       bool
	// DiskUnreadable: a disk directory with the name exists, but its record
	// cannot be read, so its size and whether it can be reused are not
	// known. DisksUnknown is set too.
	DiskUnreadable bool
	// Stays are the rules of other VMs that name this VM: they stay in
	// their policies after the removal, and a new VM with this hostname
	// would be reached by them.
	Stays        []string
	StaysUnknown bool
}

// RemovalFacts are the lists a removal review is made from. A nil list
// could not be read.
type RemovalFacts struct {
	VMs           []helperipc.VMInfo
	Vaults        []helperipc.VaultInfo
	Disks         []helperipc.DiskInfo
	Projects      []ProjectResult
	ProjectIssues []string
	Net           []helperipc.VMNet
}

// ReviewRemoval makes the review of removing name from what is known.
func ReviewRemoval(name string, f RemovalFacts) RemovalReview {
	r := RemovalReview{Name: name, Label: name,
		VMsUnknown: f.VMs == nil, VaultsUnknown: f.Vaults == nil, DisksUnknown: f.Disks == nil, StaysUnknown: f.Net == nil,
		ProjectsUnknown: f.Projects == nil || len(f.ProjectIssues) > 0, ProjectIssues: f.ProjectIssues}
	if i := slices.IndexFunc(f.VMs, func(v helperipc.VMInfo) bool { return v.Name == name }); i >= 0 {
		v := f.VMs[i]
		r.State, r.Image, r.Definition, r.Instance = State(v), v.Image, v.Definition, v.Instance
		if r.Instance == "" {
			r.Instance = v.LastInstance
		}
		if v.Label != "" {
			r.Label = v.Label
		}
	}
	for _, p := range f.Projects {
		if p.IsVMMember(name) {
			r.Projects = append(r.Projects, p.Name)
		}
	}
	if i := slices.IndexFunc(f.Vaults, func(v helperipc.VaultInfo) bool { return v.Name == name }); i >= 0 {
		r.Vault = &f.Vaults[i]
	}
	if i := slices.IndexFunc(f.Disks, func(d helperipc.DiskInfo) bool { return d.Name == name && !d.Ephemeral }); i >= 0 {
		if f.Disks[i].Unreadable {
			r.DisksUnknown, r.DiskUnreadable = true, true
		} else {
			r.Disk = &f.Disks[i]
		}
	}
	r.Stays = RulesNaming(f.Net, name)
	return r
}

// RulesNaming are the rules in the policies of other VMs in net that name
// the VM name: routes to it and listen entries that let it in.
func RulesNaming(net []helperipc.VMNet, name string) []string {
	var out []string
	for _, v := range net {
		if v.Name == name {
			continue
		}
		for _, rt := range v.Routes {
			if rt.To == name {
				out = append(out, fmt.Sprintf("%s → %s:%d, outgoing rule on %s", v.Name, name, rt.Port, v.Name))
			}
		}
		for _, l := range v.Listen {
			if slices.Contains(l.From, name) {
				out = append(out, fmt.Sprintf("%s → %s:%d, caller rule on %s", name, v.Name, l.Port, v.Name))
			}
		}
	}
	return out
}

// ReadRemovalReview reads the lists a removal review needs from be.
func ReadRemovalReview(be Backend, name string) RemovalReview {
	var f RemovalFacts
	if resp, err := be(helperipc.Request{Op: helperipc.OpList, All: true}); err == nil && resp.Error == "" {
		f.VMs = nonNil(resp.VMs)
	}
	if resp, err := be(helperipc.Request{Op: helperipc.OpVaults}); err == nil && resp.Error == "" {
		f.Vaults = nonNil(resp.Vaults)
	}
	// The disk of this one VM is looked up by name, so a disk whose
	// record cannot be read is reported to its user too.
	if resp, err := be(helperipc.Request{Op: helperipc.OpDisks, Name: name}); err == nil && resp.Error == "" {
		f.Disks = nonNil(resp.Disks)
	}
	if resp, err := be(helperipc.Request{Op: helperipc.OpNetwork}); err == nil && resp.Error == "" {
		f.Net = nonNil(resp.Net)
	}
	f.Projects, f.ProjectIssues = ProjectIndex()
	return ReviewRemoval(name, f)
}

// nonNil is an empty list for a list that was read and held nothing.
func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// Removal review verdicts, as rm -dry-run gives them. They are about
// whether the removal would go ahead. Lists of what stays that could not be
// read are named in the review's "unknown" list.
const (
	RemovalEligible = "eligible" // the removal would go ahead
	RemovalRefused  = "refused"  // the removal would be refused
	RemovalUnknown  = "unknown"  // the VM list could not be read
)

// Verdict says whether the reviewed removal would go ahead, bound to an
// expected instance and definition when they are given, and why not.
func (r RemovalReview) Verdict(instance, definition string) (verdict, why string) {
	switch {
	case r.VMsUnknown:
		return RemovalUnknown, "Cannot read the VM list, so the review cannot tell whether " + r.Name + " can be removed"
	case r.State == "":
		return RemovalRefused, "No saved VM has the hostname " + r.Name
	case r.State != helperipc.StateStopped:
		return RemovalRefused, "The VM " + r.Name + " is " + strings.ToLower(Shown(r.State)) + ". Only a stopped VM can be removed"
	case instance != "" && instance != r.Instance:
		return RemovalRefused, "The saved VM " + r.Name + " is not the instance " + instance + ". The VM may have restarted or been replaced. Run scuro ps -a before retrying"
	case definition != "" && definition != r.Definition:
		return RemovalRefused, "The saved VM " + r.Name + " is not the definition " + definition + ". It was replaced"
	}
	return RemovalEligible, ""
}

// KeepsStorage reports whether a vault or a disk stays, or may stay.
func (r RemovalReview) KeepsStorage() bool {
	return r.Vault != nil || r.Disk != nil || r.VaultsUnknown || r.DisksUnknown
}

// Rows are the review's facts, one in each row.
func (r RemovalReview) Rows() [][2]string {
	unknown := "Unknown. The list could not be read"
	rows := [][2]string{{"Label", term.Clean(r.Label)}, {"Hostname", r.Name}}
	switch {
	case r.VMsUnknown:
		rows = append(rows, [2]string{"State", unknown})
	case r.State == "":
		rows = append(rows, [2]string{"State", "No saved VM has this hostname"})
	default:
		rows = append(rows, [2]string{"State", Shown(r.State)}, [2]string{"Image", term.Clean(r.Image)})
	}
	if r.State != "" || r.VMsUnknown {
		rows = append(rows, [2]string{"Definition", "Removal includes the saved policy"})
	}
	projects := "None"
	switch {
	case len(r.Projects) > 0 && r.ProjectsUnknown:
		projects = "Remove VM membership from " + strings.Join(r.Projects, ", ") + ". Other projects could not be read"
	case len(r.Projects) > 0:
		projects = "Remove VM membership from " + strings.Join(r.Projects, ", ")
	case r.ProjectsUnknown:
		projects = "Unknown. A project could not be read"
	}
	rows = append(rows, [2]string{"Projects", projects})
	switch {
	case r.Vault != nil:
		rows = append(rows, [2]string{"Vault", "Kept, " + term.SizeMiB(r.Vault.MiB)})
	case r.VaultsUnknown:
		rows = append(rows, [2]string{"Vault", unknown})
	default:
		rows = append(rows, [2]string{"Vault", "None"})
	}
	switch {
	case r.Disk != nil:
		rows = append(rows, [2]string{"Disk", "Kept, " + term.HumanBytes(r.Disk.Bytes)})
	case r.DiskUnreadable:
		rows = append(rows, [2]string{"Disk", "Disk record unreadable. Size and reuse are unknown"})
	case r.DisksUnknown:
		rows = append(rows, [2]string{"Disk", unknown})
	default:
		rows = append(rows, [2]string{"Disk", "None"})
	}
	switch {
	case r.StaysUnknown:
		rows = append(rows, [2]string{"Rules That Stay", "Unknown. The network rules could not be read"})
	case len(r.Stays) > 0:
		rows = append(rows, [2]string{"Rules That Stay", term.Sentence(CountWord(len(r.Stays), "rule", "rules")) + " on other VMs name it: " + strings.Join(r.Stays, "; ")})
	}
	return rows
}

// Notes say what a kept vault or disk needs to be used again. A policy
// file alone does not bring a vault back: the image build it is sealed
// to must be there too.
func (r RemovalReview) Notes() []string {
	var notes []string
	if len(r.Stays) > 0 {
		notes = append(notes, "The rules that name it stay in the other VMs' policies. A new VM with the hostname "+r.Name+
			" would be reached by them. Remove them on Network › Routes in the dashboard, or with scuro project disconnect where a project lists them")
	}
	if !r.KeepsStorage() || (r.State == "" && !r.VMsUnknown) {
		return notes // no policy to save
	}
	notes = append(notes, fmt.Sprintf("To use the kept storage again, save the policy first: scuro policy save @%s FILE", r.Name))
	if r.Vault != nil {
		notes = append(notes, fmt.Sprintf("A new VM with the hostname %s attaches the vault with -reuse-vault, from the same image build", r.Name))
	}
	if r.Disk != nil {
		notes = append(notes, fmt.Sprintf("A new VM with the hostname %s attaches the disk with -reuse-disk", r.Name))
	}
	return notes
}

// JSON is the review as rm -dry-run -json gives it.
func (r RemovalReview) JSON() map[string]any {
	out := map[string]any{"action": "rm", "name": r.Name, "label": r.Label, "dry_run": true}
	var unknown []string
	if r.VMsUnknown {
		unknown = append(unknown, "vms")
	} else {
		out["state"], out["image"], out["definition"], out["instance"] = nilIfEmpty(r.State), nilIfEmpty(r.Image), nilIfEmpty(r.Definition), nilIfEmpty(r.Instance)
	}
	if r.ProjectsUnknown {
		unknown = append(unknown, "projects")
	}
	out["projects"] = nonNil(r.Projects)
	out["issues"] = nonNil(r.ProjectIssues)
	if r.VaultsUnknown {
		unknown = append(unknown, "vaults")
	} else if r.Vault != nil {
		out["vault"] = map[string]any{"mib": r.Vault.MiB}
	} else {
		out["vault"] = nil
	}
	if r.DisksUnknown {
		unknown = append(unknown, "disks")
	} else if r.Disk != nil {
		out["disk"] = map[string]any{"bytes": r.Disk.Bytes}
	} else {
		out["disk"] = nil
	}
	if r.StaysUnknown {
		unknown = append(unknown, "network")
	}
	out["rules_that_stay"] = nonNil(r.Stays)
	out["unknown"] = nonNil(unknown)
	return out
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// MemberReview is what stays allowed once a member leaves a project.
// Leaving changes no policy, so every route its policy and the other ends'
// policies open stays open, and so does any host command its policy allows.
type MemberReview struct {
	Project, Name string
	File          bool                  // a file member: its file is no longer edited with the project
	Both          []policy.ProjectRoute // the policies of both ends allow it
	MemberSide    []policy.ProjectRoute // the other end is outside the project: only the member's side was read
	HostExec      bool                  // the member's policy lets this host run commands
	Unknown       []string              // what could not be assessed
	Also          []string              // other personal projects that list the VM
	AlsoUnknown   bool                  // a personal project could not be read
}

// ReviewMember makes the review of removing name from the project r, read
// with its checks. index is the list of personal projects.
func ReviewMember(r ProjectResult, name string, index []ProjectResult, issues []string) MemberReview {
	v := MemberReview{Project: r.Name, Name: name, AlsoUnknown: index == nil || len(issues) > 0}
	if i := slices.IndexFunc(r.Members, func(m MemberState) bool { return m.Name == name }); i >= 0 {
		m := r.Members[i]
		v.File = m.Kind == "file"
		if m.Problem != "" {
			v.Unknown = append(v.Unknown, "Its policy: "+term.Clean(m.Problem))
		}
	}
	for _, c := range r.Checks {
		if c.From != name && c.To != name {
			continue
		}
		route := policy.ProjectRoute{From: c.From, To: c.To, Port: c.Port}
		switch {
		case c.Check == CheckHostExec && c.Found == FoundOn:
			v.HostExec = true
		case c.Check == CheckHostExec && c.Found == CheckUnknown:
			v.Unknown = append(v.Unknown, "Host commands: a policy cannot be read")
		case c.Check != CheckRoute:
			// Host commands that stay off leave nothing open.
		case c.Found == CheckAgreed:
			v.Both = append(v.Both, route)
		case c.Found == FoundOutside || c.Found == StatusRemote:
			v.MemberSide = append(v.MemberSide, route)
		case c.Found == CheckUnknown:
			v.Unknown = append(v.Unknown, RouteText(route)+": a policy cannot be read")
		}
	}
	for _, p := range index {
		if p.Path != r.Path && p.IsVMMember(name) {
			v.Also = append(v.Also, p.Name)
		}
	}
	return v
}

// ReadMemberReview reads the project ref, checked, and the personal
// projects, for the review of removing name from ref.
func ReadMemberReview(be Backend, ref, name string) (MemberReview, error) {
	path, err := ResolveProject(ref)
	if err != nil {
		return MemberReview{}, err
	}
	r := ReadProject(path, be)
	if r.Status == AccessInvalid {
		return MemberReview{}, errors.New(r.Problem)
	}
	if !r.IsMember(name) {
		return MemberReview{}, fmt.Errorf("cannot remove %s. It is not in %s", name, r.Name)
	}
	index, issues := ProjectIndex()
	return ReviewMember(r, name, index, issues), nil
}

// Remains reports whether access stays after the removal, or may: then the
// removal asks first.
func (v MemberReview) Remains() bool {
	return len(v.Both) > 0 || len(v.MemberSide) > 0 || v.HostExec || len(v.Unknown) > 0
}

// Rows are what stays, one fact in each row. They are empty when nothing
// stays allowed and everything could be read.
func (v MemberReview) Rows() [][2]string {
	var rows [][2]string
	for _, r := range v.Both {
		rows = append(rows, [2]string{"Still Allowed", RouteText(r) + ", by both policies"})
	}
	for _, r := range v.MemberSide {
		rows = append(rows, [2]string{"Still Allowed", RouteText(r) + ", member side only"})
	}
	if v.HostExec {
		rows = append(rows, [2]string{"Host Commands", "Still allowed by its policy"})
	}
	for _, u := range v.Unknown {
		rows = append(rows, [2]string{"Unknown", u})
	}
	switch {
	case len(v.Also) > 0:
		rows = append(rows, [2]string{"Also In", strings.Join(v.Also, ", ")})
	case v.AlsoUnknown && len(rows) > 0:
		rows = append(rows, [2]string{"Also In", "Unknown. A project could not be read"})
	}
	return rows
}

// Summary is the review in one sentence, for the question.
func (v MemberReview) Summary() string {
	n := len(v.Both) + len(v.MemberSide)
	s := "The VM and its policy stay as they are"
	if v.File {
		s = "The file stays as it is, but the project no longer edits it"
	}
	switch {
	case n > 0:
		s += ". " + term.Sentence(CountWord(n, "connection", "connections")) + " stay allowed"
	case v.HostExec:
		s += ". Host commands stay allowed"
	}
	if len(v.Unknown) > 0 {
		s += ". Some access could not be checked"
	}
	return s
}
