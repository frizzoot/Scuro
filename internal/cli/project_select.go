package cli

import (
	"fmt"
	"slices"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// A project command takes a VM the way every VM command does: by its
// hostname, by its exact label, or as @HOSTNAME. project add looks among
// the VMs the daemon lists (ResolveVM). remove, connect and disconnect look
// among the project's members, so a label never picks a VM outside the
// project when a member was meant. scuro.json keeps hostnames only.

// remoteEnd reports whether s names a VM on a paired host: NAME.PEER or
// PEER/NAME.
func remoteEnd(s string) bool {
	_, _, called := policy.SplitRemoteName(s)
	_, _, calls := policy.SplitRemoteFrom(s)
	return called || calls
}

// ResolveMember turns a VM operand of a project command into a hostname.
// It matches a member's hostname and a VM member's label; a text that
// matches two members, such as the label of one and the hostname of
// another, is refused with their hostnames. With outside, an end that is
// not a member is taken too, as disconnect allows: NAME.PEER or PEER/NAME
// on a paired host, or a VM of this host by its label or hostname.
// @HOSTNAME, or @ before a paired-host end, names it exactly. When the list
// of VMs cannot be read, only the @ form works. A project of policy files
// alone has no labels: its policies name every end by hostname, so the
// operand is the hostname, and no daemon is needed.
func ResolveMember(be app.Backend, ref, arg string, outside bool) (string, error) {
	if arg == "" {
		return arg, nil // the command says that it is not a member
	}
	if end, ok := strings.CutPrefix(arg, "@"); ok {
		if !policy.ValidName(end) && !(outside && remoteEnd(end)) {
			return "", &app.HintError{Msg: fmt.Sprintf("The hostname %s is not valid", term.Quote(end))}
		}
		return end, nil
	}
	path, err := app.ResolveProject(ref)
	if err != nil {
		return "", err
	}
	root, p, err := app.OpenProjectFile(app.ProjectPath(path))
	if err != nil {
		return "", err
	}
	root.Close()
	if !slices.ContainsFunc(p.Members, func(m policy.ProjectMember) bool { return m.File == "" }) {
		return arg, nil
	}
	resp, err := be(helperipc.Request{Op: helperipc.OpList, All: true})
	if err != nil || resp.Error != "" {
		hint := "Name the VM by its hostname, such as @web"
		if policy.ValidName(arg) || remoteEnd(arg) {
			hint = "To name the VM by its hostname, use @" + arg
		}
		return "", &app.HintError{Msg: fmt.Sprintf("Cannot look up the VM %s. The list of VMs is not available. Nothing changed", term.Quote(arg)), Hint: hint}
	}
	vms := resp.VMs
	label := map[string]string{}
	for _, v := range vms {
		label[v.Name] = v.Label
	}
	var hits []string
	for _, m := range p.Members {
		if (m.Name == arg || (m.File == "" && label[m.Name] == arg)) && !slices.Contains(hits, m.Name) {
			hits = append(hits, m.Name)
		}
	}
	if outside && remoteEnd(arg) {
		hits = append(hits, arg)
	}
	if len(hits) == 0 && outside {
		for _, v := range vms {
			if (v.Name == arg || v.Label == arg) && !slices.Contains(hits, v.Name) {
				hits = append(hits, v.Name)
			}
		}
	}
	switch len(hits) {
	case 0:
		return arg, nil // the command says that it is not a member
	case 1:
		return hits[0], nil
	}
	var names []string
	for _, h := range hits {
		names = append(names, "@"+h)
	}
	slices.Sort(names)
	return "", &app.HintError{Msg: fmt.Sprintf("More than one VM has the label or hostname %s: %s. Nothing changed", term.Quote(arg), strings.Join(names, ", ")),
		Hint: "Name one VM by its hostname, such as " + names[0]}
}
