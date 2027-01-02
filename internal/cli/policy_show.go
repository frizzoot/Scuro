package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
	"scuro/internal/textsafe"
)

// policyShowHint follows a policy name that no policy directory has. A VM
// and a policy can share a name and still differ, so the command never falls
// back to the VM: it names the command for each.
const policyShowHint = "To see the rules of a VM, run scuro info VM. To see those of a policy file, run scuro policy show FILE"

// policyOfVM reports whether the operand of policy show names a VM: only
// @HOSTNAME does. A policy file whose name starts with @ is given with its
// directory, such as ./@web.json.
func policyOfVM(arg string) bool {
	return strings.HasPrefix(arg, "@") && !strings.ContainsRune(arg, '/')
}

// readVMPolicy reads the policy in force for the VM that arg (@HOSTNAME)
// names, as policy save does, and reports a failure. The daemon answers only
// for a VM that this account manages.
func readVMPolicy(arg string, stderr io.Writer) (*policy.Policy, helperipc.VMPolicy, bool) {
	m, ok := vmArg(arg, stderr)
	if !ok {
		return nil, helperipc.VMPolicy{}, false
	}
	p, row, err := app.VMPolicy(app.DaemonCall, m.Name)
	if err != nil {
		msg, hint := errHint(err)
		term.UIErr(stderr, msg, hint)
		return nil, row, false
	}
	return p, row, true
}

// policyShowCmd prints what a policy file, or the policy of a VM, allows, in
// plain words.
func policyShowCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("policy show", flag.ContinueOnError)
	fs.Usage = flagUsage(fs, stderr)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprint(stderr, policyUsage)
		return 2
	}
	if policyOfVM(fs.Arg(0)) {
		p, row, ok := readVMPolicy(fs.Arg(0), stderr)
		if !ok {
			return 1
		}
		io.WriteString(stdout, ShowPolicy(p))
		if row.SavedDiffers {
			term.UINote(stderr, "The policy saved for the next start of %s is different", row.Name)
		}
		return 0
	}
	path, err := ResolvePolicy(fs.Arg(0))
	if err != nil {
		term.UIErr(stderr, term.ErrText(err), policyShowHint)
		return 1
	}
	p, err := policy.Load(path)
	if err != nil {
		writePolicyProblems(stderr, term.ErrText(err))
		if h := policyInputHint(path); h != "" {
			doctorHint(stderr, h)
			return 1
		}
		doctorHint(stderr, policyCheckHint(path))
		return 1
	}
	io.WriteString(stdout, ShowPolicy(p))
	return 0
}

// policyCheckHint names the command that checks path. A command is offered
// only when the printed word is the same file: a name that printing would
// change (a control character, a final full stop that the hint drops, a
// leading ~/ that the shell would expand) gets the command without it.
func policyCheckHint(path string) string {
	word := term.ShellWord(path)
	if textsafe.Line(path) != path || strings.HasPrefix(path, "~/") || term.Tidy(word) != word {
		return "Run scuro policy check FILE with the original file path"
	}
	return "Check the file: scuro policy check " + word
}

// policyLabelWidth is the label column of `scuro policy show`. Every label
// fits it.
const policyLabelWidth = 10

// ShowPolicy describes what a policy allows. Everything it does not list is blocked.
func ShowPolicy(p *policy.Policy) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", p.Name)
	for _, r := range app.PolicyRows(p) {
		for i, l := range r.Lines {
			k := r.Label
			if i > 0 {
				k = ""
			}
			fmt.Fprintf(&b, "  %-*s  %s\n", policyLabelWidth, k, l)
		}
	}
	return b.String()
}

// newPolicyNotes follows the flags in `scuro policy new -h`.
const newPolicyNotes = `
-network starts from a preset:
  none        no Internet access, and no -allow rules
  web-read    any public site, read only (no uploads)
  web-full    full Internet: any public site on ports 22, 80 and 443.
              The VM can send data to any site
  debian      Debian's software sources, download only
Without -network and without -allow rules, the policy gives no Internet access.
-allow-read gives a named host read-only access (GET, HEAD and OPTIONS only;
a request URL can still carry data). -allow-full gives full access to the
host or address range and its ports, and '*:PORT' names any public site.
Every rule states its access.
The policy is printed, or saved with -o. Check it with scuro policy check.
`

// policyNewCmd prints a starting policy for one of the network presets.
func policyNewCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("policy new", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	preset := fs.String("network", "", "Internet access `PRESET`, listed below")
	vcpus := fs.Int("vcpus", 2, "Virtual CPUs")
	mem := fs.Int("memory", 1024, "Memory in `MiB`")
	scratch := fs.Int("scratch", 0, "Encrypted scratch disk in `MiB` (0: none)")
	outFile := fs.String("o", "", "Save the policy to `FILE` instead of printing it")
	image := fs.String("image", "", "The installed `IMAGE` a new VM made from it boots (default: the image named like the policy)")
	var read, full listFlag
	fs.Var(&read, "allow-read", "Read-only access to `HOST:PORT[,PORT]` (repeat for more)")
	fs.Var(&full, "allow-full", "Full access to `HOST:PORT[,PORT]` or CIDR:PORT (repeat for more)")
	help := func(w io.Writer) {
		fmt.Fprint(w, usageOf("policy new"))
		WriteFlags(w, fs)
		fmt.Fprint(w, newPolicyNotes)
	}
	operands, err := parseAnywhere(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		help(stdout)
		return 0
	}
	if err != nil || len(operands) != 1 {
		help(stderr)
		return 2
	}
	name := operands[0]
	p, err := app.PresetPolicy(name, *preset, read, full, *vcpus, *mem, *scratch)
	if err == nil && *image != "" {
		p.Image.Name = *image
		err = policy.Validate(p)
	}
	if err != nil {
		msg, hint := errHint(err)
		if hint == "" {
			hint = "Show the options: scuro policy new -h"
		}
		term.UIErr(stderr, msg, hint)
		return 1
	}
	data, err := app.MarshalPolicy(p)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	if *outFile == "" {
		stdout.Write(data)
		return 0
	}
	if dir := filepath.Dir(*outFile); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			term.UIErr(stderr, "Cannot make the directory "+dir+": "+term.ErrText(err))
			return 1
		}
	}
	f, err := os.OpenFile(*outFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if errors.Is(err, os.ErrExist) {
		term.UIErr(stderr, *outFile+" already exists", "Choose a file name that does not exist yet")
		return 1
	}
	if err != nil {
		term.UIErr(stderr, "Cannot write "+*outFile+": "+term.ErrText(err))
		return 1
	}
	_, werr := f.Write(data)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		term.UIErr(stderr, werr.Error())
		return 1
	}
	term.UIOK(stdout, "wrote %s", *outFile)
	return 0
}

// policyCheckRows are the facts policy check prints for a valid file: the
// name and a short form of the rows of policy show, with the same labels and
// values.
func policyCheckRows(p *policy.Policy) [][2]string {
	rows := [][2]string{{"Name", p.Name}}
	for _, r := range app.PolicyRows(p) {
		switch r.Label {
		case "Image Rule", "GPU":
			rows = append(rows, [2]string{r.Label, r.Lines[0]})
		}
	}
	internet := countText(len(p.Network.Egress))
	if p.Network.FullInternet() {
		internet = policy.FullInternetNote
	}
	return append(rows, [2]string{"Internet", internet})
}
