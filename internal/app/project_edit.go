package app

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"scuro/internal/policy"
	"scuro/internal/term"
)

func JoinNames(names []string) string {
	var b bytes.Buffer
	for i, n := range names {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(term.Clean(n))
	}
	return b.String()
}

// projectEdit holds a project for a change: the directory is locked, and the
// file is replaced only if nothing else changed it meanwhile.
type projectEdit struct {
	path     string
	root     *os.Root
	lock     *os.File
	Original []byte
	p        *policy.Project
}

func OpenProjectEdit(ref string) (*projectEdit, error) {
	path, err := ResolveProject(ref)
	if err != nil {
		return nil, err
	}
	if filepath.Base(path) != ProjectFile {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			return nil, missingProject(path)
		}
		return nil, errors.New("choose a project directory or its scuro.json file")
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if errors.Is(err, os.ErrNotExist) {
		return nil, missingProject(path)
	} else if err != nil {
		return nil, err
	}
	e := &projectEdit{root: root, path: path}
	e.lock, err = root.Open(".")
	if err == nil {
		err = syscall.Flock(int(e.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if errors.Is(err, syscall.EWOULDBLOCK) {
			err = errors.New("another change to the project is in progress. Try again")
		}
	}
	if err == nil {
		e.Original, err = projectRead(root, ProjectFile)
		if errors.Is(err, os.ErrNotExist) {
			e.Close()
			return nil, missingProject(path) // it names the directory already
		}
	}
	if err == nil {
		e.p, err = policy.ParseProject(e.Original)
	}
	if err != nil {
		e.Close()
		return nil, fmt.Errorf("%s: %w", ProjectName(path), err)
	}
	return e, nil
}

func (e *projectEdit) Close() {
	if e.lock != nil {
		e.lock.Close()
	}
	e.root.Close()
}

// name is the project's name, for messages.
func (e *projectEdit) name() string { return ProjectName(e.path) }

func (e *projectEdit) Commit() error {
	data, err := e.render()
	if err != nil {
		return err
	}
	return e.save(data)
}

// render is the project file's new text, checked as it will be read.
func (e *projectEdit) render() ([]byte, error) {
	SortProject(e.p)
	return ProjectJSON(e.p)
}

// save replaces the project file with data, unless something else changed
// it since it was read.
func (e *projectEdit) save(data []byte) error {
	err := replaceUnchanged(e.root, ProjectFile, data, e.Original)
	if errors.Is(err, errChangedMeanwhile) {
		return errors.New("the project changed during the edit. Check the project and try again")
	}
	if err == nil {
		e.Original = data
	}
	return err
}

// unchanged says whether the project file is still as it was read.
func (e *projectEdit) unchanged() error {
	now, err := projectRead(e.root, ProjectFile)
	if err == nil && !bytes.Equal(now, e.Original) {
		err = errors.New("the project changed during the edit. Check the project and try again")
	}
	return err
}

// errChangedMeanwhile: a file changed after it was read for an edit.
var errChangedMeanwhile = errors.New("changed during this edit")

// errGoneMeanwhile: a file was removed after it was read for an edit.
var errGoneMeanwhile = fmt.Errorf("%w: removed", errChangedMeanwhile)

// keptError: a member's policy file changed or was removed after it was
// read, and what was done meanwhile was kept.
type keptError struct {
	file string
	gone bool
}

func (e keptError) Error() string {
	if e.gone {
		return e.file + " was removed during the edit"
	}
	return e.file + " changed during the edit and was kept as it is"
}

func (keptError) Is(target error) bool { return target == errChangedMeanwhile }

// replaceUnchanged replaces the file at path in one step, but only while it
// still holds original: a change made meanwhile by another program is kept,
// and the error is errChangedMeanwhile. A missing file is not created.
func replaceUnchanged(root *os.Root, path string, data, original []byte) error {
	tmp := filepath.Join(filepath.Dir(path), ".scuro-"+rand.Text())
	if err := WriteProjectFileNew(root, tmp, data); err != nil {
		return err
	}
	defer root.Remove(tmp)
	now, err := projectRead(root, path)
	if errors.Is(err, os.ErrNotExist) {
		return errGoneMeanwhile
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(now, original) {
		return errChangedMeanwhile
	}
	return root.Rename(tmp, path)
}

func (e *projectEdit) member(name string) (policy.ProjectMember, bool) {
	for _, m := range e.p.Members {
		if m.Name == name {
			return m, true
		}
	}
	return policy.ProjectMember{}, false
}

func (e *projectEdit) CanAdd(name string) error {
	if !policy.ValidName(name) || name == policy.PeerHost {
		return errors.New("cannot add the VM. The name is not valid")
	}
	if _, ok := e.member(name); ok {
		return fmt.Errorf("cannot add %s. It is already in %s", name, e.name())
	}
	if len(e.p.Members) >= policy.MaxProjectMembers {
		return fmt.Errorf("cannot add %s. %s has %d members, the limit", name, e.name(), policy.MaxProjectMembers)
	}
	return nil
}

// addVM adds a saved VM and lists the access its policy gives: its routes
// that work and its host commands.
func (e *projectEdit) addVM(vms *vmPolicies, name string) (ProjectChange, error) {
	if _, err := vms.get(name); err != nil {
		return ProjectChange{}, err
	}
	e.p.Members = append(e.p.Members, policy.ProjectMember{Name: name})
	read, err := readMembersConsistent(e.root, e.p, vms)
	if err != nil {
		return ProjectChange{}, err
	}
	for _, s := range read.states {
		if s.Name == name && s.Problem != "" {
			return ProjectChange{}, fmt.Errorf("cannot read the policy of %s: %s", name, s.Problem)
		}
	}
	change := ProjectChange{Project: e.name(), Path: e.path, Name: name}
	open, blocked := OpenRoutes(e.p, read.ends)
	for _, r := range open {
		if (r.From == name || r.To == name) && !slices.Contains(e.p.Routes, r) {
			e.p.Routes = append(e.p.Routes, r)
			change.Added = append(change.Added, r)
		}
	}
	for _, b := range blocked {
		if b.From == name || b.To == name {
			change.Blocked = append(change.Blocked, b)
		}
	}
	for _, end := range read.ends {
		if end.VM == name && end.Pol.Network.HostExec && !slices.Contains(e.p.HostExec, name) {
			e.p.HostExec = append(e.p.HostExec, name)
			change.HostOn = append(change.HostOn, name)
		}
	}
	return change, nil
}

// AddProjectVM adds a saved VM to a project and lists the access its policy
// gives. Nothing is copied: the check reads the VM's policy each time.
func AddProjectVM(be Backend, ref, name string, run ProjectRun) (ProjectChange, error) {
	e, err := OpenProjectEdit(ref)
	if err != nil {
		return ProjectChange{}, err
	}
	defer e.Close()
	if err := e.CanAdd(name); err != nil {
		return ProjectChange{}, err
	}
	change, err := e.addVM(NewVMPolicies(be), name)
	if err != nil {
		return ProjectChange{}, fmt.Errorf("cannot add %s. %s", name, term.Sentence(term.Tidy(term.ErrText(err))))
	}
	return e.finish(change, run)
}

// AcceptProject makes the project list exactly the access that its
// members' policies give. A route that does not work is never listed.
func AcceptProject(be Backend, ref string, run ProjectRun) (ProjectChange, error) {
	e, err := OpenProjectEdit(ref)
	if err != nil {
		return ProjectChange{}, err
	}
	defer e.Close()
	read, err := readMembersConsistent(e.root, e.p, NewVMPolicies(be))
	if err != nil {
		return ProjectChange{}, fmt.Errorf("%w. No project changes were saved. Run scuro project check %s again", err, projectRefArg(e.path))
	}
	for _, s := range read.states {
		if s.Problem != "" {
			return ProjectChange{}, fmt.Errorf("cannot accept the policies of %s. The policy of %s cannot be read: %s", e.name(), s.Name, s.Problem)
		}
	}
	change := ProjectChange{Project: e.name(), Path: e.path}
	open, blocked := OpenRoutes(e.p, read.ends)
	change.Blocked = blocked
	for _, r := range open {
		if !slices.Contains(e.p.Routes, r) {
			change.Added = append(change.Added, r)
		}
	}
	for _, r := range e.p.Routes {
		if !slices.Contains(open, r) {
			change.Removed = append(change.Removed, r)
		}
	}
	want := []string{}
	for _, end := range read.ends {
		if end.Pol.Network.HostExec {
			want = append(want, end.VM)
		}
	}
	for _, n := range want {
		if !slices.Contains(e.p.HostExec, n) {
			change.HostOn = append(change.HostOn, n)
		}
	}
	for _, n := range e.p.HostExec {
		if !slices.Contains(want, n) {
			change.HostOff = append(change.HostOff, n)
		}
	}
	if change.Changed() {
		e.p.Routes, e.p.HostExec = open, want
	}
	return e.finish(change, run)
}

// remove drops a member, the routes that no longer touch a member and its
// host commands. A route between the member and another member stays: the
// other member's policy still gives it.
func (e *projectEdit) remove(name string) ProjectChange {
	change := ProjectChange{Project: e.name(), Path: e.path, Name: name}
	e.p.Members = slices.DeleteFunc(e.p.Members, func(m policy.ProjectMember) bool { return m.Name == name })
	members := map[string]bool{}
	for _, m := range e.p.Members {
		members[m.Name] = true
	}
	e.p.Routes = slices.DeleteFunc(e.p.Routes, func(r policy.ProjectRoute) bool {
		drop := !members[r.From] && !members[r.To]
		if drop {
			change.Removed = append(change.Removed, r)
		}
		return drop
	})
	e.p.HostExec = slices.DeleteFunc(e.p.HostExec, func(n string) bool { return n == name })
	return change
}

// RemoveMember removes a member from a project. Its VM and its policy stay
// as they are, and the change says what access stays with them.
func RemoveMember(be Backend, ref, name string, run ProjectRun) (ProjectChange, error) {
	e, err := OpenProjectEdit(ref)
	if err != nil {
		return ProjectChange{}, err
	}
	defer e.Close()
	if _, ok := e.member(name); !ok {
		return ProjectChange{}, fmt.Errorf("cannot remove %s. It is not in %s", name, e.name())
	}
	stays, err := ReadMemberReview(be, e.path, name)
	if err != nil {
		return ProjectChange{}, err
	}
	change := e.remove(name)
	change.Stays = &stays
	return e.finish(change, run)
}

// ConnectMembers lets one member reach another on a port, or stops it: it
// changes both policies, the route in the caller's and the listen rule in
// the other's, and the route the project lists. Every policy is read,
// checked and changed in memory before the first one is saved. The listen
// rule is saved first when connecting and last when disconnecting, so a
// change that stops halfway never leaves a route open that the project does
// not list. Scuro previews each VM's change before the first one is saved,
// so a refusal changes nothing. A change that stops halfway is a
// PartialError. Disconnecting also takes one end that is not a member, such
// as a VM that was renamed or a VM on a paired host: only the member's
// policy changes.
func ConnectMembers(be Backend, ref, from, to string, port int, connect bool, run ProjectRun) (ProjectChange, error) {
	if from == to {
		return ProjectChange{}, errors.New("choose two different members")
	}
	for _, end := range []string{from, to} {
		if end == policy.PeerHost {
			return ProjectChange{}, errors.New("the host is not a project member. Host access is set in each VM's policy, in network.listen")
		}
	}
	e, err := OpenProjectEdit(ref)
	if err != nil {
		return ProjectChange{}, err
	}
	defer e.Close()
	fm, fromIn := e.member(from)
	tm, toIn := e.member(to)
	switch {
	case !fromIn && !toIn:
		return ProjectChange{}, fmt.Errorf("neither %s nor %s is in %s", from, to, e.name())
	case connect && !fromIn:
		return ProjectChange{}, fmt.Errorf("the VM %s is not in %s", term.Quote(from), e.name())
	case connect && !toIn:
		return ProjectChange{}, fmt.Errorf("the VM %s is not in %s", term.Quote(to), e.name())
	}
	// The end that is not a member is a VM on this host, or on a paired host:
	// NAME.PEER when it is called, PEER/NAME when it calls.
	remotePeer, remoteVM, remoteTo := "", "", false
	switch {
	case !toIn:
		if vm, peer, ok := policy.SplitRemoteName(to); ok {
			remotePeer, remoteVM, remoteTo = peer, vm, true
		} else if !policy.ValidName(to) {
			return ProjectChange{}, fmt.Errorf("the name %s is not a hostname", term.Quote(to))
		}
	case !fromIn:
		if _, _, ok := policy.SplitRemoteFrom(from); !ok && !policy.ValidName(from) {
			return ProjectChange{}, fmt.Errorf("the name %s is not a hostname", term.Quote(from))
		}
	}
	caller := func(n *NetRules) bool {
		if remoteTo {
			r := policy.RemoteRoute{Peer: remotePeer, VM: remoteVM, Port: port}
			if !slices.Contains(n.Remote, r) {
				return false
			}
			n.Remote = slices.DeleteFunc(n.Remote, func(x policy.RemoteRoute) bool { return x == r })
			return true
		}
		route := policy.Route{To: to, Port: port}
		has := slices.Contains(n.Routes, route)
		if connect && !has {
			n.Routes = append(n.Routes, route)
			return true
		}
		if !connect && has {
			n.Routes = slices.DeleteFunc(n.Routes, func(r policy.Route) bool { return r == route })
			return true
		}
		return false
	}
	server := func(n *NetRules) bool {
		for i, l := range n.Listen {
			if l.Port != port {
				continue
			}
			has := slices.Contains(l.From, from)
			switch {
			case connect && !has:
				n.Listen[i].From = append(slices.Clone(l.From), from)
				return true
			case !connect && has:
				n.Listen[i].From = slices.DeleteFunc(slices.Clone(l.From), func(f string) bool { return f == from })
				if len(n.Listen[i].From) == 0 {
					n.Listen = slices.Delete(n.Listen, i, i+1)
				}
				return true
			}
			return false
		}
		if connect {
			n.Listen = append(n.Listen, policy.Listen{Port: port, From: []string{from}})
			return true
		}
		return false
	}
	type step struct {
		m    policy.ProjectMember
		edit func(*NetRules) bool
	}
	var steps []step
	if toIn {
		steps = append(steps, step{tm, server})
	}
	if fromIn {
		steps = append(steps, step{fm, caller})
	}
	if !connect {
		slices.Reverse(steps)
	}
	// Read, check and change every policy, and the project, before saving
	// any of them.
	vms := NewVMPolicies(be)
	var edits []policyEdit
	for _, s := range steps {
		pe, err := e.prepareEdit(vms, s.m, s.edit)
		if err != nil {
			return ProjectChange{}, err
		}
		if pe.out != nil {
			edits = append(edits, pe)
		}
	}
	change := ProjectChange{Project: e.name(), Path: e.path}
	listed := policy.ProjectRoute{From: from, To: to, Port: port}
	has := slices.Contains(e.p.Routes, listed)
	switch {
	case connect && !has:
		e.p.Routes = append(e.p.Routes, listed)
		change.Added = append(change.Added, listed)
	case !connect && has:
		e.p.Routes = slices.DeleteFunc(e.p.Routes, func(r policy.ProjectRoute) bool { return r == listed })
		change.Removed = append(change.Removed, listed)
	}
	for _, pe := range edits {
		pc, err := previewPolicy(be, pe)
		if err != nil {
			return ProjectChange{}, fmt.Errorf("%w. Nothing was changed", err)
		}
		change.Policies = append(change.Policies, pc)
	}
	change, data, err := e.review(change, edits, run)
	if err != nil || data == nil {
		return change, err
	}
	// What a failed save leaves behind, and how to finish or undo it.
	var saved []string
	partial := func(err error, step string) (ProjectChange, error) {
		out := &PartialError{Err: err, Saved: saved, Step: step}
		var in *PartialError
		switch {
		case errors.As(err, &in): // one policy is changed in part, or its state is not known
			out.Unknown = in.Unknown
		case len(saved) == 0:
			return ProjectChange{}, err
		}
		if len(saved) == 0 {
			return change, out
		}
		what := "The policy of " + saved[0] + " was"
		if len(saved) > 1 {
			what = "The policies of " + strings.Join(saved, " and ") + " were"
		}
		how := "To finish, run the same command again"
		if connect {
			how = fmt.Sprintf("Run the same command again to finish, or scuro project disconnect %s %s %s %d to undo it", projectRefArg(e.path), from, to, port)
		}
		out.Err = fmt.Errorf("%w. %s already changed. %s", err, what, how)
		return change, out
	}
	for i, pe := range edits {
		how, err := e.savePolicy(be, pe)
		if err != nil {
			if len(saved) == 0 && errors.Is(err, errChangedMeanwhile) {
				err = fmt.Errorf("%w. Nothing was changed. Try again", err)
			}
			return partial(err, "policy:"+pe.m.Name)
		}
		saved = append(saved, pe.m.Name)
		change.Policies[i].done = how
	}
	if err := e.save(data); err != nil {
		return partial(err, "project")
	}
	return change, nil
}

// projectRefArg is how a command names the project at path: its name, or
// "." for the project in the current directory.
func projectRefArg(path string) string {
	if ref := projectRefOf(path); ref != "" {
		return ref
	}
	return "."
}

// NetRules are the parts of a policy's network section that a project
// connects and disconnects.
type NetRules struct {
	Routes []policy.Route
	Listen []policy.Listen
	Remote []policy.RemoteRoute
}

// policyEdit is a member's changed policy, ready to save.
type policyEdit struct {
	m   policy.ProjectMember
	out []byte // nil: nothing to change
	// repair: out is the running VM's policy in force, unchanged, applied
	// again with saved: the saved policy, which still had the old rule,
	// with the same change. Its other differences stay.
	repair bool
	// saved, savedBase: for a running VM whose saved rules differ, its
	// saved policy with the same change (helperipc.Request.SavedPolicy).
	saved     []byte
	savedBase string
	base      string // for a VM member: the saved policy the change starts from
	text      []byte // for a file member: the file as it was read
}

// prepareEdit reads a member's policy with the same checks as a project
// check (valid, and naming the member) and returns it changed by edit. It
// saves nothing.
func (e *projectEdit) prepareEdit(vms *vmPolicies, m policy.ProjectMember, edit func(*NetRules) bool) (policyEdit, error) {
	_, text, base, err := loadMember(e.root, m, vms)
	if err != nil {
		return policyEdit{}, fmt.Errorf("cannot change the policy of %s. %s", m.Name, term.Sentence(term.ErrText(err)))
	}
	out, err := EditNetwork(text, edit)
	if err != nil {
		return policyEdit{}, fmt.Errorf("cannot change the policy of %s. %s", m.Name, term.Sentence(term.ErrText(err)))
	}
	pe := policyEdit{m: m, out: out, base: base, text: text}
	if m.File == "" {
		// A running VM whose saved policy holds other rules: the same
		// change is made to the saved copy, so its next start has it and
		// the other differences stay.
		if v, err := vms.get(m.Name); err == nil && v.Running && v.SavedDiffers {
			saved, err := savedCopy(v, edit)
			if err != nil {
				return policyEdit{}, fmt.Errorf("cannot change the saved policy of %s. %s", m.Name, term.Sentence(term.ErrText(err)))
			}
			pe.saved, pe.savedBase = saved, v.SavedBase
			if out == nil && string(saved) != v.SavedText {
				pe.out, pe.repair = text, true
			}
		}
	}
	return pe, nil
}

// savePolicy saves a changed policy. A VM's policy goes to Scuro, which
// applies it to the running VM or saves it for the next start; a file is
// replaced. It says how the change was made.
func (e *projectEdit) savePolicy(be Backend, pe policyEdit) (string, error) {
	m := pe.m
	if m.File != "" {
		err := replaceUnchanged(e.root, m.File, pe.out, pe.text)
		if errors.Is(err, errChangedMeanwhile) {
			return "", keptError{file: m.File, gone: errors.Is(err, errGoneMeanwhile)}
		}
		if err != nil {
			return "", fmt.Errorf("cannot save %s: %s", m.File, term.ErrText(err))
		}
		return "Saved in " + m.File, nil
	}
	resp, err := be(pe.request(false))
	if err != nil {
		return "", &PartialError{Err: fmt.Errorf("cannot change the policy of %s. The daemon did not answer: %w", m.Name, err), Unknown: true}
	}
	if resp.Error != "" {
		return "", fmt.Errorf("cannot change the policy of %s. %s", m.Name, term.Sentence(term.Tidy(term.WithoutComponent(resp.Error))))
	}
	switch a := resp.Apply; {
	case a != nil && a.SaveFailed:
		return "", &PartialError{Err: fmt.Errorf("the new rules of %s are active but were not saved. A restart uses the old rules", m.Name)}
	case a != nil && a.Live && pe.repair:
		return "Saved the change for the next start", nil
	case a != nil && a.Live:
		return "Applied to the running VM", nil
	}
	return "Saved for the next start", nil
}

// EditNetwork applies edit to the routes, listen rules and paired-host
// routes of a policy document and returns the new document, or nil when
// nothing changed. A local port that leads to a route taken away goes with
// it. The other fields are kept as they are, and the result must be a valid
// policy.
func EditNetwork(text []byte, edit func(*NetRules) bool) ([]byte, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(text, &doc); err != nil {
		return nil, err
	}
	if doc == nil {
		return nil, errors.New("the policy is not a JSON object")
	}
	var network map[string]json.RawMessage
	if raw, ok := doc["network"]; ok {
		if err := json.Unmarshal(raw, &network); err != nil {
			return nil, err
		}
	}
	if network == nil { // missing or null
		network = map[string]json.RawMessage{}
	}
	var n NetRules
	var local []policy.LocalPort
	for key, v := range map[string]any{"routes": &n.Routes, "listen": &n.Listen, "remote": &n.Remote, "local_ports": &local} {
		if raw, ok := network[key]; ok {
			if err := json.Unmarshal(raw, v); err != nil {
				return nil, err
			}
		}
	}
	if !edit(&n) {
		return nil, nil
	}
	local = slices.DeleteFunc(local, func(lp policy.LocalPort) bool {
		return lp.To != policy.PeerHost && !slices.Contains(n.Routes, policy.Route{To: lp.To, Port: lp.Port})
	})
	set := func(key string, v any, count int) error {
		if count == 0 {
			delete(network, key)
			return nil
		}
		raw, err := json.Marshal(v)
		network[key] = raw
		return err
	}
	for _, f := range []struct {
		key   string
		v     any
		count int
	}{{"routes", n.Routes, len(n.Routes)}, {"listen", n.Listen, len(n.Listen)}, {"remote", n.Remote, len(n.Remote)}, {"local_ports", local, len(local)}} {
		if err := set(f.key, f.v, f.count); err != nil {
			return nil, err
		}
	}
	raw, err := json.Marshal(network)
	if err != nil {
		return nil, err
	}
	doc["network"] = raw
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	out = append(out, '\n')
	if _, err := policy.Parse(out); err != nil {
		return nil, err
	}
	return out, nil
}
