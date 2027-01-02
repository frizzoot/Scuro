package cli

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// A VM operand names a VM by its hostname or by its label. @HOSTNAME names
// it by hostname only, so a script or a recovery command can never reach
// another VM whose label happens to match. A label is matched exactly,
// case and spaces included: never by prefix, and never by turning it into a
// hostname. The match is against the VMs the daemon lists for this user,
// running and stopped; another user's labels are not listed.

// vmMatch is the outcome of looking up a VM operand.
type vmMatch struct {
	Name  string // the hostname, when one VM matched
	Label string // its label, or its hostname when it has none
}

// ResolveVM turns a VM operand into a hostname. Without the daemon's list
// an operand cannot be checked against the labels, so only @HOSTNAME goes
// through then.
func ResolveVM(be app.Backend, arg string) (vmMatch, error) {
	if host, ok := strings.CutPrefix(arg, "@"); ok {
		if !policy.ValidName(host) {
			return vmMatch{}, &app.HintError{Msg: fmt.Sprintf("The hostname %s is not valid", term.Quote(host))}
		}
		return vmMatch{Name: host, Label: host}, nil
	}
	// An address (web.scuro) names the VM by its hostname too.
	host := strings.TrimSuffix(arg, vmDomain)
	valid := policy.ValidName(host)
	resp, err := be(helperipc.Request{Op: helperipc.OpList, All: true})
	if err != nil || resp.Error != "" {
		hint := "Name the VM by its hostname, such as @web"
		if valid {
			hint = "To name the VM by its hostname, use @" + host
		}
		return vmMatch{}, &app.HintError{Msg: fmt.Sprintf("Cannot look up the VM %s. The list of VMs is not available. Nothing changed", term.Quote(arg)), Hint: hint}
	}
	var hits []helperipc.VMInfo
	for _, v := range resp.VMs {
		if (v.Name == host || v.Label == arg) && !slices.ContainsFunc(hits, func(h helperipc.VMInfo) bool { return h.Name == v.Name }) {
			hits = append(hits, v)
		}
	}
	switch len(hits) {
	case 0:
		if valid {
			return vmMatch{Name: host, Label: host}, nil
		}
		return vmMatch{}, &app.HintError{Msg: fmt.Sprintf("No VM has the label or hostname %s", term.Quote(arg)),
			Hint: "List the VMs: scuro ps -a"}
	case 1:
		label := hits[0].Label
		if label == "" {
			label = hits[0].Name
		}
		return vmMatch{Name: hits[0].Name, Label: label}, nil
	}
	var names []string
	for _, h := range hits {
		names = append(names, "@"+h.Name)
	}
	slices.Sort(names)
	return vmMatch{}, &app.HintError{Msg: fmt.Sprintf("More than one VM has the label or hostname %s: %s. Nothing changed", term.Quote(arg), strings.Join(names, ", ")),
		Hint: "Name one VM by its hostname, such as " + names[0]}
}

// vmArg resolves a VM operand for a command and reports a failure.
func vmArg(arg string, stderr io.Writer) (vmMatch, bool) {
	m, err := ResolveVM(app.DaemonCall, arg)
	if err != nil {
		msg, hint := errHint(err)
		term.UIErr(stderr, msg, hint)
		return vmMatch{}, false
	}
	return m, true
}

// resolveName is ResolveVM for a parser that wants only the hostname.
func resolveName(arg string) (string, error) {
	m, err := ResolveVM(app.DaemonCall, arg)
	return m.Name, err
}

// ShortLabel cuts a label to n characters, with an ellipsis, and cleans it
// for a terminal.
func ShortLabel(s string, n int) string {
	s = term.Clean(s)
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// labelOf is the label of the VM name, or name when it has none or the list
// cannot be read.
func labelOf(be app.Backend, name string) string {
	resp, err := be(helperipc.Request{Op: helperipc.OpList, All: true})
	if err != nil || resp.Error != "" {
		return name
	}
	for _, v := range resp.VMs {
		if v.Name == name && v.Label != "" {
			return v.Label
		}
	}
	return name
}

// operandAt says which operand of a command is its VM, counted from the
// end of its operands: 1 for the last one, 2 for the one before it. It is
// also how many operands the command takes.
var operandAt = map[string]int{
	"start": 1, "stop": 1, "restart": 1, "pause": 1, "resume": 1, "rm": 1,
	"info": 1, "logs": 1, "console": 1, "attest": 1,
	"clone": 2, "rename": 2,
	"net activity": 1, "watch": 1,
}

// operandIndexes are the positions in args of a command's operands: the
// words that are not its options or their values, before and after "--".
// It reads the options the way the command's own parser does, from the
// command table.
func operandIndexes(args []string) []int {
	c, words, _ := specFor(args)
	takesValue := map[string]bool{}
	for _, f := range strings.Fields(c.flags) {
		name, kind, _ := strings.Cut(f, "=")
		takesValue[name] = kind != ""
	}
	var out []int
	for i := words; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			for j := i + 1; j < len(args); j++ {
				out = append(out, j)
			}
			break
		}
		if len(a) < 2 || a[0] != '-' {
			out = append(out, i)
			continue
		}
		name, _, inline := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if takesValue[name] && !inline {
			i++ // the option's value
		}
	}
	return out
}

// resolveOperand replaces the VM operand of a command with its hostname,
// so the command and its JSON output work with the hostname alone. The
// operand is found after the command's options and after "--" alike, and
// a failed or ambiguous lookup stops the command before it sends anything.
func resolveOperand(args []string, stderr io.Writer) ([]string, bool) {
	if len(args) < 2 {
		return args, true
	}
	at, ok := operandAt[args[0]]
	if !ok {
		at, ok = operandAt[args[0]+" "+args[1]]
	}
	if !ok {
		return args, true
	}
	ops := operandIndexes(args)
	if len(ops) != at {
		return args, true // the command prints its usage
	}
	i := ops[0]
	if args[i] == "" {
		return args, true
	}
	m, ok := vmArg(args[i], stderr)
	if !ok {
		return nil, false
	}
	out := slices.Clone(args)
	out[i] = m.Name
	return out, true
}
