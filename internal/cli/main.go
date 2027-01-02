// Package cli is the scuro command line: the command table, help, shell
// completion, flag parsing, and each command's questions and output. It also
// holds the daemon entry point and the MCP server (mcp.go), which runs scuro
// commands in-process. What a command does, and what the dashboard shares with
// it, is in internal/app. Privileged work is done by scuro-helper, a separate
// binary.
package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"scuro/internal/app"
	"scuro/internal/gpu"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
	"scuro/internal/textsafe"
	"scuro/internal/vm"
)

// RunDashboard starts the dashboard. cmd/scuro sets it, so that this package
// does not import the dashboard, which imports this one.
var RunDashboard func(args []string, stdout, stderr io.Writer) int

// Main runs the scuro command with the process's arguments and exits.
func Main() {
	if len(os.Args) > 1 && os.Args[1] == "--import-tool" {
		os.Exit(runImportTool(os.Args[2:]))
	}
	os.Setenv("PATH", withSystemDirs(os.Getenv("PATH")))
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// withSystemDirs adds the directories for system programs that path lacks to its end.
// Debian leaves them out for normal users, but veritysetup, debootstrap and
// modinfo are there. The installers do the same.
func withSystemDirs(path string) string {
	if path == "" {
		path = "/usr/bin:/bin"
	}
	dirs := filepath.SplitList(path)
	for _, d := range []string{"/usr/local/sbin", "/usr/sbin", "/sbin"} {
		if !slices.Contains(dirs, d) {
			path += string(filepath.ListSeparator) + d
		}
	}
	return path
}

// run answers a request for help on any command (`scuro vault backup -h`)
// on standard output with status 0: asking for help is not wrong usage. The
// help comes from the command table. Everything else goes straight to the
// command.
func run(args []string, stdout, stderr io.Writer) int {
	if c, ok := helpRequest(args); ok {
		return writeHelp(c, stdout)
	}
	args, ok := resolveOperand(hoistOptions(args), stderr)
	if !ok {
		return 1
	}
	return dispatch(args, stdout, stderr)
}

func dispatch(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, overview)
		return 2
	}
	if rc, ok := unknownAction(args, stderr); ok {
		return rc
	}
	if !onLinux && needsHost(args) {
		return needsLinux(args, stderr)
	}
	switch args[0] {
	case "project":
		return projectCmd(args[1:], stdout, stderr)
	case "policy":
		return policyCmd(args[1:], stdout, stderr)
	case "gpu":
		return gpuCmd(args[1:], gpu.Sysfs("/sys"), stdout, stderr)
	case "stop":
		return lifecycleJSON("stop", lastArg, stopCmd)(args[1:], stdout, stderr)
	case "control":
		return controlCmd(args[1:], os.Stdin, stdout, stderr)
	case "pause":
		return lifecycleJSON("pause", lastArg, func(a []string, o, e io.Writer) int {
			return nameCmd(helperipc.OpPause, SynopsisOf("pause"), a, o, e)
		})(args[1:], stdout, stderr)
	case "resume":
		return lifecycleJSON("resume", lastArg, func(a []string, o, e io.Writer) int {
			return nameCmd(helperipc.OpResume, SynopsisOf("resume"), a, o, e)
		})(args[1:], stdout, stderr)
	case "start":
		return startCmd(args[1:], stdout, stderr)
	case "restart":
		return restartCmd(args[1:], stdout, stderr)
	case "clone":
		return cloneCmd(args[1:], stdout, stderr)
	case "create":
		return createCmd(args[1:], stdout, stderr)
	case "try":
		return tryCmd(args[1:], os.Stdin, stdout, stderr)
	case "rename":
		return renameCmd(args[1:], stdout, stderr)
	case "rm":
		if rest, asJSON := jsonFlag(args[1:]); asJSON {
			// A preview has its own JSON: the review, not the result. The
			// parsed flags decide, so -dry-run=true previews too.
			r, ok := parseRm(rest, SynopsisOf("rm"), stderr)
			if !ok {
				return 2
			}
			if r.dryRun {
				return rmDryRun(r, true, stdout, stderr)
			}
		}
		return lifecycleJSON("rm", lastArg, func(a []string, o, e io.Writer) int {
			return nameCmd(helperipc.OpRemove, SynopsisOf("rm"), a, o, e)
		})(args[1:], stdout, stderr)
	case "forward":
		return forwardCmd(args[1:], stdout, stderr)
	case "release":
		return releaseCmd(args[1:], stdout, stderr)
	case "image":
		return imagesCmd(args[1:], stdout, stderr)
	case "kernel":
		return kernelCmd(args[1:], stdout, stderr)
	case "ssh":
		return sshCmd(args[1:], stdout, stderr)
	case "exec":
		return execCmd(args[1:], os.Stdin, stdout, stderr)
	case "cp":
		return cpCmd(args[1:], stdout, stderr)
	case "logs":
		return logsCmd(args[1:], stdout, stderr)
	case "watch":
		return watchCmd(args[1:], stdout, stderr)
	case "terminal":
		return terminalCmd(args[1:], os.Stdin, stdout, stderr)
	case "session":
		return sessionCmd(args[1:], os.Stdin, stdout, stderr)
	case "console":
		return consoleCmd(args[1:], stdout, stderr)
	case "upgrade-check":
		if len(args) != 1 {
			return 2
		}
		return callDaemon(helperipc.Request{Op: helperipc.OpUpgradeCheck}, false, stdout, stderr)
	case "ps":
		return psCmd(args[1:], stdout, stderr)
	case "info":
		return infoCmd(args[1:], stdout, stderr)
	case "net":
		return netCmd(args[1:], stdout, stderr)
	case "mcp":
		return mcpCmd(args[1:], os.Stdin, stdout, stderr)
	case "report":
		return reportCmd(args[1:], stdout, stderr)
	case "dashboard":
		return RunDashboard(args[1:], stdout, stderr)
	case "attest":
		return attestCmd(args[1:], stdout, stderr)
	case "storage":
		return storageCmd(args[1:], stdout, stderr)
	case "uninstall":
		return uninstallCmd(args[1:], stdout, stderr)
	case "upgrade":
		return upgradeCmd(args[1:], os.Stdin, stdout, stderr)
	case "doctor":
		return doctorCmd(args[1:], stdout, stderr)
	case "user":
		return usersCmd(args[1:], stdout, stderr)
	case "daemon":
		return daemonCmd(args[1:], stderr)
	case "build":
		return buildCmd(args[1:], os.Stdin, stdout, stderr)
	case "vault":
		return vaultCmd(args[1:], stdout, stderr)
	case "disk":
		return diskCmd(args[1:], os.Stdin, stdout, stderr)
	case "import":
		return importCmd(args[1:], os.Stdin, stdout, stderr)
	case "import-oci":
		return importOCICmd(args[1:], os.Stdin, stdout, stderr)
	case "secret":
		return SecretCmd(args[1:], stdout, stderr)
	case "limits":
		return limitsCmd(args[1:], stdout, stderr)
	case "firewall":
		return firewallCmd(args[1:], stdout, stderr)
	case "agent":
		return agentCmd(args[1:], os.Stdin, stdout, stderr)
	case "peer":
		return peerCmd(args[1:], os.Stdin, stdout, stderr)
	case "completion":
		return completionScript(args[1:], stdout, stderr)
	case "version":
		if err := versionCmd(args[1:], stdout); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		return 0
	case "help", "-h", "--help":
		return helpCmd(args[1:], stdout, stderr)
	}
	return unknownCommand(args[0], stderr)
}

var policyUsage = usageOf("policy")

func policyCmd(args []string, stdout, stderr io.Writer) int {
	if rest, asJSON := jsonFlag(args); asJSON && len(rest) >= 1 && (rest[0] == "check" || rest[0] == "show") {
		return policyJSON(rest, stdout, stderr)
	}
	if len(args) >= 1 && args[0] == "apply" {
		return policyApplyCmd(args[1:], stdout, stderr)
	}
	if len(args) >= 1 && args[0] == "show" {
		return policyShowCmd(args[1:], stdout, stderr)
	}
	if len(args) >= 1 && args[0] == "new" {
		return policyNewCmd(args[1:], stdout, stderr)
	}
	if len(args) >= 1 && args[0] == "save" {
		return policySaveCmd(args[1:], stdout, stderr)
	}
	if len(args) >= 1 && args[0] == "routes" {
		return policyRoutesCmd(args[1:], stdout, stderr)
	}
	if len(args) < 2 || args[0] != "check" {
		fmt.Fprint(stderr, policyUsage)
		return 2
	}
	status, named := 0, false
	for _, f := range args[1:] {
		p, err := policy.Load(f)
		if err != nil {
			msg := term.ErrText(err)
			if name := textsafe.Line(f); !strings.Contains(msg, name) {
				msg = name + ": " + msg
			}
			writePolicyProblems(stderr, msg)
			if h := policyInputHint(f); h != "" {
				doctorHint(stderr, h)
				named = true
			}
			status = 1
			continue
		}
		term.UIOK(stdout, "%s is valid", textsafe.Line(f))
		term.UIRows(stdout, policyCheckRows(p)...)
	}
	if status != 0 && !named {
		doctorHint(stderr, "Read the format: scuro help guide policy")
	}
	return status
}

// writePolicyProblems prints one Error line for a policy file and one row for each
// problem the validator found in it, field first.
func writePolicyProblems(w io.Writer, msg string) {
	head, list, ok := strings.Cut(msg, ":\n  ")
	if !ok {
		term.UIErr(w, msg)
		return
	}
	term.UIErr(w, head)
	var rows [][2]string
	for _, p := range strings.Split(list, "\n  ") {
		field, text, found := strings.Cut(p, ": ")
		if !found {
			field, text = "Policy", p
		}
		rows = append(rows, [2]string{field, term.UpperFirst(text)})
	}
	term.UIRows(w, rows...)
}

func gpuCmd(args []string, sys gpu.Sysfs, stdout, stderr io.Writer) int {
	if err := vm.NoGPU(); err != nil && len(args) > 0 && args[0] != "ls" {
		term.UIErr(stderr, err.Error())
		return 1
	}
	if len(args) >= 1 && args[0] == "take" {
		return gpuTake(args[1:], stdout, stderr)
	}
	if len(args) >= 1 && args[0] == "setup" {
		return gpuSetupCmd(args[1:], sys, stdout, stderr)
	}
	if len(args) >= 1 && args[0] == "give" {
		if len(args) > 2 || (len(args) == 2 && !policy.ValidPCIAddr(args[1])) {
			fmt.Fprint(stderr, usageOf("gpu give"))
			return 2
		}
		addr := ""
		if len(args) == 2 {
			addr = args[1]
		}
		return app.GPUHandoff("stop", addr, stdout, stderr, false, false)
	}
	if len(args) >= 1 && args[0] == "reserve" {
		return gpuReserve("enable", args[1:], stdout, stderr)
	}
	if len(args) >= 1 && args[0] == "unreserve" {
		return gpuReserve("disable", args[1:], stdout, stderr)
	}
	if len(args) == 1 && args[0] == "keep" {
		return app.GPUKeep(stdout, stderr)
	}
	if len(args) == 1 && args[0] == "ls" {
		return gpuList(stdout, stderr)
	}
	if len(args) < 2 || args[0] != "preflight" {
		fmt.Fprint(stderr, usageOf("gpu"))
		return 2
	}
	for _, a := range args[1:] {
		if !policy.ValidPCIAddr(a) {
			term.UIErr(stderr, fmt.Sprintf("%q is not a PCI address like 0000:01:00.0", a), "List GPUs: lspci -D -nn | grep -i nvidia")
			return 2
		}
	}
	r := sys.Preflight(args[1:])
	for _, d := range r.Devices {
		fmt.Fprintf(stdout, "device  %s  %s:%s class %s driver %q group %d\n", d.Addr, d.Vendor, d.Device, d.Class, d.Driver, d.Group)
	}
	for _, d := range r.Bridges {
		fmt.Fprintf(stdout, "bridge  %s  stays on the host (same group, not passed through)\n", d.Addr)
	}
	if r.OK() {
		term.UIOK(stdout, "Passthrough can be tried")
		return 0
	}
	for _, p := range r.Problems {
		fmt.Fprintln(stdout, "problem:", p)
	}
	term.UIErr(stderr, "these devices cannot be passed through safely", "Resolve the problems above, then run again: scuro gpu preflight ADDR...")
	return 1
}

// policyApplyCmd sends a policy file to one VM: a running VM swaps in its
// network rules, and a stopped VM keeps the policy for its next start. The
// VM operand chooses the VM. A file written for another hostname is sent as
// a copy that carries the chosen VM's hostname (PolicyForVM); the file
// itself stays as it is.
func policyApplyCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("policy apply", flag.ContinueOnError)
	fs.Usage = flagUsage(fs, stderr)
	fs.SetOutput(stderr)
	dry := fs.Bool("dry-run", false, "show the changes without making them")
	yes := fs.Bool("y", false, "apply a change that may add access without asking")
	asJSON := fs.Bool("json", false, "print the policy change result as JSON")
	reviewed := fs.String("base", "", "apply only what this review showed: the base that -dry-run -json reports")
	read := fs.String("allow-read", "", "add read-only access to `HOST:PORT` now and for the next start, in place of a policy")
	instance := fs.String("instance", "", "with -allow-read, change only the running VM instance with this ID")
	operands, err := parseAnywhere(fs, args)
	if err != nil {
		return 2
	}
	bound := flagGiven(fs, "base")
	reading := flagGiven(fs, "allow-read")
	want := 2
	if reading {
		want = 1
	}
	if len(operands) != want || (reading && *read == "") || (flagGiven(fs, "instance") && (!reading || *instance == "")) {
		fmt.Fprint(stderr, policyUsage)
		return 2
	}
	if bound && (*dry || !validReviewBase(*reviewed)) {
		term.UIErr(stderr, "-base needs the base value that -dry-run -json reported, and cannot be used with -dry-run. Nothing was changed")
		return 2
	}
	m, ok := vmArg(operands[0], stderr)
	if !ok {
		return 1
	}
	vm := m.Name
	if reading {
		return sendPolicyChange(readChange(vm, *read, *instance), *reviewed, *dry, *yes, *asJSON, stdout, stderr)
	}
	path, err := ResolvePolicy(operands[1])
	if err != nil {
		term.UIErr(stderr, term.ErrText(err), "Pass a file instead: scuro policy apply VM FILE")
		return 1
	}
	// The policy shown and the policy sent are the same bytes.
	src, source, err := policy.Read(path)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err), "Correct the policy, then check it with: scuro policy check "+path)
		return 1
	}
	text, _, err := app.PolicyForVM(source, vm)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err)+". No settings changed")
		term.UIRows(stderr, [2]string{"File", path}, [2]string{"VM", vm})
		return 1
	}
	// Where the policy came from, and what the copy changes: shown with
	// every preview.
	from := [][2]string{{"File", path}}
	if src.Name != vm {
		from = append(from, [2]string{"Hostname", src.Name + " in the file, " + vm + " in the copy applied"})
	}
	quoted := "'" + strings.ReplaceAll(path, "'", "'\"'\"'") + "'"
	return sendPolicyChange(policyChange{
		vm: vm, from: from, content: text, operands: fmt.Sprintf("@%s %s", vm, quoted), file: quoted,
		req: helperipc.Request{Op: helperipc.OpApply, Name: vm, Policy: string(text)},
	}, *reviewed, *dry, *yes, *asJSON, stdout, stderr)
}

// policyChange is one change for sendPolicyChange: a policy file, or one rule.
type policyChange struct {
	vm       string
	req      helperipc.Request // without DryRun and ApplyBase
	from     [][2]string       // where the change came from
	content  []byte            // what -base covers besides the state of the VM
	operands string            // what follows scuro policy apply, to do it again
	file     string            // quoted for a shell, "" for a rule
}

// readChange adds one read-only rule. The daemon makes the new policies, so
// that the rule goes into the policy in force and into the saved one.
func readChange(vm, dest, instance string) policyChange {
	return policyChange{
		vm: vm, from: [][2]string{{"Read-only site", dest}}, content: []byte("allow-read " + dest),
		operands: fmt.Sprintf("-allow-read %s @%s", term.Clean(dest), vm),
		req:      helperipc.Request{Op: helperipc.OpAllowRead, Name: vm, AllowRead: dest, ExpectedInstance: instance},
	}
}

// sendPolicyChange previews c, asks when it may add access, and applies it.
// reviewed is the value of -base, or "".
func sendPolicyChange(c policyChange, reviewed string, dry, yes, asJSON bool, stdout, stderr io.Writer) int {
	vm, from, text, quoted, bound := c.vm, c.from, c.content, c.file, reviewed != ""
	call := func(dryRun bool, base string) (*helperipc.Response, bool) {
		req := c.req
		req.DryRun, req.ApplyBase = dryRun, base
		resp, err := app.DaemonCall(req)
		if err != nil {
			app.DaemonUnreachable(stderr, err)
			return nil, false
		}
		if req.Op == helperipc.OpAllowRead && helperipc.IsOldDaemon(req.Op, resp.Error) {
			term.UIErr(stderr, "The running Scuro service is older than this command and cannot add a single rule. Nothing was changed",
				"Stop the VMs, then restart the services: "+restartServices,
				"Or change the policy itself: scuro policy apply VM FILE")
			return nil, false
		}
		if resp.Error != "" {
			if req.Op == helperipc.OpAllowRead {
				term.UIErr(stderr, resp.Error)
			} else if resp.Apply != nil && resp.Apply.RequiresStop {
				term.UIErr(stderr, resp.Error, fmt.Sprintf("Save the policy while stopped: scuro stop @%s && scuro policy apply @%s %s && scuro start @%s", vm, vm, quoted, vm))
			} else {
				term.UIErr(stderr, resp.Error, "List the VMs: scuro ps -a")
			}
			return nil, false
		}
		return resp, true
	}
	// Look first, with -y too. The apply is then bound to the state that
	// the daemon previewed, and refused if the VM or its policy changed
	// since. A change that the daemon cannot show to only remove access is
	// shown, and asked about unless -y answers: for a stopped VM too, since
	// its next start uses the new policy.
	preview, ok := call(true, "")
	if !ok {
		return 1
	}
	a := preview.Apply
	if a == nil || a.Base == "" {
		term.UIErr(stderr, "The daemon did not return a preview of the change. Nothing was changed")
		return 1
	}
	if dry && asJSON {
		return writePolicyApplyJSON(stdout, stderr, vm, a, reviewBase(a.Base, text))
	}
	if bound && reviewed != reviewBase(a.Base, text) {
		term.UIErr(stderr, "The VM, its policy or the policy file changed after the review. Nothing was changed",
			"Review the changes again: scuro policy apply -dry-run "+c.operands)
		return 1
	}
	if c.req.Op == helperipc.OpAllowRead && a.Live && !a.LiveOnly && len(a.Changes) > 0 && len(a.SavedChanges) == 0 {
		from = append(from, [2]string{"Next start", "Already allowed"})
	}
	base, saving := a.Base, len(a.Changes) == 0 && (a.SavedDiffers || len(a.SavedChanges) > 0)
	switch {
	case len(a.Changes) > 0:
		if dry {
			if a.Live {
				term.UIOK(stdout, "Checked the new network rules for %s. Nothing was applied", vm)
			} else {
				term.UIOK(stdout, "Checked the new policy for %s. Nothing was saved", vm)
			}
			term.UIRows(stdout, append(from, applyRows(a)...)...)
			writeSavedChanges(stdout, a)
			return 0
		}
		if !a.OnlyRemoves {
			shown := stdout
			if asJSON {
				shown = stderr
			}
			what, question := "the running VM", "Apply these changes to "+vm+" now?"
			if !a.Live {
				what, question = "the stopped VM", "Save these changes for the next start of "+vm+"?"
			}
			fmt.Fprintf(shown, "Changes to %s %s:\n", what, term.Clean(vm))
			term.UIRows(shown, append(from, applyRows(a)...)...)
			writeSavedChanges(shown, a)
			if !yes {
				ok, code := confirmAction(os.Stdin, shown, stderr, false,
					"These changes may add access to "+what+" "+vm+". Run it in a terminal to confirm, or add -y",
					"Nothing was changed",
					question)
				if !ok {
					return code
				}
			}
		}
	case saving:
		// The running VM has these rules, and its next start would not:
		// applying saves them. The live rules do not change, so that says
		// nothing about the save: unless the daemon established that it
		// only removes access, it is shown and asked about.
		if dry {
			term.UINote(stdout, "The running VM %s already uses these network rules. Its saved policy for the next start differs", vm)
			term.UIRows(stdout, from...)
			writeSavedChanges(stdout, a)
			return 0
		}
		if !a.SavedOnlyRemoves {
			shown := stdout
			if asJSON {
				shown = stderr
			}
			fmt.Fprintf(shown, "The running VM %s already uses these rules. Saving them changes its policy for the next start:\n", term.Clean(vm))
			term.UIRows(shown, from...)
			writeSavedChanges(shown, a)
			if !yes {
				ok, code := confirmAction(os.Stdin, shown, stderr, false,
					"Saving these rules may add access at the next start of "+vm+". Run it in a terminal to confirm, or add -y",
					"Nothing was changed",
					"Save these changes for the next start of "+vm+"?")
				if !ok {
					return code
				}
			}
		}
	case dry:
		nothingChanged(stdout, vm)
		return 0
	}
	warned := a.LiveOnly && !a.OnlyRemoves // in the review above
	resp, ok := call(false, base)
	if !ok {
		return 1
	}
	a = resp.Apply
	if asJSON {
		return writePolicyApplyJSON(stdout, stderr, vm, a, "")
	}
	if a != nil && (warned || a.SaveFailed || len(a.Changes) == 0) {
		a.LiveOnly = false // say it once
	}
	switch {
	case a == nil:
		if strings.HasPrefix(resp.Log, "no changes") {
			nothingChanged(stdout, vm)
		} else {
			io.WriteString(stdout, resp.Log)
		}
		return 0
	case len(a.Changes) == 0 && a.SaveFailed:
		term.UINote(stdout, "The running VM %s already uses these network rules", vm)
	case len(a.Changes) == 0 && saving && !a.SaveFailed:
		if c.req.Op == helperipc.OpAllowRead {
			term.UIOK(stdout, "Saved the rule for the next start of %s", vm)
		} else {
			term.UIOK(stdout, "Saved the active rules for the next start of %s", vm)
		}
		term.UIRows(stdout, from...)
		writeSavedChanges(stdout, a)
		return 0
	case len(a.Changes) == 0:
		nothingChanged(stdout, vm)
	case a.Live:
		term.UIOK(stdout, "Applied the new network rules to %s", vm)
	default:
		term.UIOK(stdout, "Saved the new policy for %s. It takes effect at the next start", vm)
	}
	term.UIRows(stdout, append(from, applyRows(a)...)...)
	writeSavedChanges(stdout, a)
	if a.SaveFailed {
		term.UIWarn(stderr, "The rules are active now but were not saved for the next start. A restart would restore the previous rules. Fix the save problem, then run again: scuro policy apply %s", c.operands)
		return 1
	}
	if len(a.Changes) > 0 {
		checkProjectsWithVM(app.DaemonCall, stderr, vm)
	}
	return 0
}

// reviewBase names one review of a policy change for -base: the VM state
// that the daemon compared against (ApplyResult.Base) and the exact policy
// text that would be sent. The daemon's own base does not cover the policy
// file, so a file edited after the review gets another value here.
func reviewBase(daemonBase string, text []byte) string {
	h := sha256.New()
	fmt.Fprintf(h, "scuro policy review\n%d:%s\n%d:", len(daemonBase), daemonBase, len(text))
	h.Write(text)
	return hex.EncodeToString(h.Sum(nil))
}

// validReviewBase reports whether s has the form of a reviewBase. An empty
// value, such as an unset variable in a script, is never "no check".
func validReviewBase(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && strings.ToLower(s) == s
}

// writePolicyApplyJSON writes the result of an apply, or of a preview when
// review names it (reviewBase).
func writePolicyApplyJSON(stdout, stderr io.Writer, name string, result *helperipc.ApplyResult, review string) int {
	if result == nil {
		term.UIErr(stderr, "The daemon did not return a policy change result")
		return 1
	}
	changes := result.Changes
	if changes == nil {
		changes = []string{}
	}
	out := map[string]any{
		"name": name, "live": result.Live, "changes": changes, "dry_run": review != "",
		"closed": result.Closed, "hash": result.Hash, "save_failed": result.SaveFailed,
		"saved_differs": result.SavedDiffers, "live_only": result.LiveOnly,
		"saved_changes": orEmpty(result.SavedChanges),
	}
	if review != "" {
		out["base"] = review
		out["only_removes"] = result.OnlyRemoves
		out["saved_only_removes"] = result.SavedOnlyRemoves
	}
	rc := writeJSONObject(stdout, stderr, out)
	if result.SaveFailed {
		term.UIWarn(stderr, "The rules are active but could not be saved for the next start")
		return 1
	}
	return rc
}

// nothingChanged says that an apply made no change to the named VM.
func nothingChanged(w io.Writer, name string) {
	term.UINote(w, "Nothing was changed")
	term.UIRows(w, [2]string{"Name", name})
}

// applyRows turns the daemon's list of policy changes ("+ rule", "- rule",
// "~ setting") into rows.
func applyRows(a *helperipc.ApplyResult) [][2]string {
	var rows [][2]string
	for _, c := range a.Changes {
		sign, rest, _ := strings.Cut(c, " ")
		switch sign {
		case "+":
			rows = append(rows, [2]string{"Added", rest})
		case "-":
			rows = append(rows, [2]string{"Removed", rest})
		case "~":
			rows = append(rows, [2]string{"Changed", rest})
		default:
			rows = append(rows, [2]string{"Changed", c})
		}
	}
	if a.Closed > 0 {
		rows = append(rows, [2]string{"Closed", fmt.Sprintf("%d %s", a.Closed, term.Plural(a.Closed, "connection", "connections"))})
	}
	return rows
}

// writeSavedChanges lists how an apply to a running VM changes the policy
// saved for its next start, when the daemon reported it.
func writeSavedChanges(w io.Writer, a *helperipc.ApplyResult) {
	if a != nil && a.LiveOnly {
		term.UIWarn(w, "This change cannot be saved for the next start. No saved definition of this VM belongs to its owner")
	}
	if a == nil || !a.Live || len(a.SavedChanges) == 0 || slices.Equal(a.SavedChanges, a.Changes) {
		return
	}
	fmt.Fprintln(w, "At the next start:")
	term.UIRows(w, applyRows(&helperipc.ApplyResult{Changes: a.SavedChanges})...)
}
