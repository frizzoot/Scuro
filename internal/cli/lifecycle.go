package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// VM lifecycle commands: stop, pause, resume, start, restart, clone, rename,
// rm. Each is one request to the daemon, which checks that the caller owns
// the VM (or is root).

var StopUsage = SynopsisOf("stop")

var RestartUsage = SynopsisOf("restart")

// StopFlags parses the flags stop and restart share.
func StopFlags(cmd, usage string, args []string, stderr io.Writer) (helperipc.Request, bool) {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage); WriteFlags(stderr, fs) }
	force := fs.Bool("force", false, "turn the VM off at once, without a clean shutdown (a GPU's memory is then wiped before its next use instead)")
	fs.BoolVar(force, "f", false, "same as -force")
	timeoutHelp := fmt.Sprintf("seconds to allow for a clean shutdown (1-%d). Scuro may then power off the VM", helperipc.MaxStopTimeout)
	if cmd == "stop" {
		timeoutHelp += " unless you specify -instance"
	}
	t := fs.Int("t", helperipc.DefaultStopTimeout, timeoutHelp)
	fs.Bool("json", false, "print the result as one JSON object") // read by lifecycleJSON; listed here for help
	var instance string
	if cmd == "stop" {
		fs.StringVar(&instance, "instance", "", "target this VM instance only. Without -force, stop will not force power-off if shutdown fails")
	} else {
		fs.StringVar(&instance, "instance", "", "restart only the VM instance with this ID")
	}
	if err := fs.Parse(args); err != nil {
		return helperipc.Request{}, false
	}
	if fs.NArg() != 1 || *t < 1 || *t > helperipc.MaxStopTimeout {
		fmt.Fprint(stderr, usage)
		return helperipc.Request{}, false
	}
	if cmd == "restart" {
		req := app.ChangeRestart(fs.Arg(0), *force, *t).Req
		req.ExpectedInstance = instance
		return req, true
	}
	req := app.ChangeStop(fs.Arg(0), *force, *t).Req
	req.ExpectedInstance = instance
	return req, true
}

func stopCmd(args []string, stdout, stderr io.Writer) int {
	req, ok := StopFlags("stop", StopUsage, args, stderr)
	if !ok {
		return 2
	}
	if !req.Force {
		uiProgress(stdout, "Requesting shutdown of %s. Waiting up to %d seconds", req.Name, req.Timeout)
	}
	resp, ok := lifecycleCall(req, stderr)
	if !ok {
		return 1
	}
	// A log means the clean shutdown failed and the VM was turned off.
	if req.Force || resp.Log != "" {
		term.UIOK(stdout, "Turned off %s", req.Name)
	} else {
		term.UIOK(stdout, "Stopped %s", req.Name)
	}
	return 0
}

// restartCmd stops a VM and starts it again. With -json the result is the
// start reply itself: the new boot's row, never a later lookup by name,
// which another boot could answer. A reply that does not name exactly one
// new boot of the VM is an unknown outcome.
func restartCmd(args []string, stdout, stderr io.Writer) int {
	args, asJSON := jsonFlag(args)
	req, ok := StopFlags("restart", RestartUsage, args, stderr)
	if !ok {
		return 2
	}
	resp, ok := lifecycleCall(req, stderr)
	if !ok {
		return 1
	}
	if !asJSON {
		writeStarted(stdout, resp.VMs, "restarted")
		return 0
	}
	if len(resp.VMs) != 1 || resp.VMs[0].Name != req.Name || resp.VMs[0].Instance == "" || resp.VMs[0].Instance == req.ExpectedInstance {
		term.UIErr(stderr, "The restart of "+req.Name+" ended, but its reply does not confirm the new boot", "Check the VM: scuro ps -a")
		return 1
	}
	return writeJSONObject(stdout, stderr, map[string]any{"action": "restart", "name": req.Name, "vm": resp.VMs[0]})
}

// nameCmd runs an op that takes just a VM name.
func nameCmd(op, usage string, args []string, stdout, stderr io.Writer) int {
	var r rmArgs
	if op == helperipc.OpRemove {
		var ok bool
		if r, ok = parseRm(args, usage, stderr); !ok {
			return 2
		}
	} else {
		var ok bool
		if r.name, r.instance, ok = parsePause(args, usage, stderr); !ok {
			return 2
		}
	}
	name, yes, dryRun, instance := r.name, r.yes, r.dryRun, r.instance
	c := map[string]func(string) app.Change{
		helperipc.OpPause: app.ChangePause, helperipc.OpResume: app.ChangeResume, helperipc.OpRemove: app.ChangeRemoveVM,
	}[op]
	if c == nil {
		term.UIErr(stderr, "unknown VM action "+op)
		return 2
	}
	if op == helperipc.OpRemove && dryRun {
		return rmDryRun(r, false, stdout, stderr)
	}
	var shown []string // project problems the review already reported
	var definition string
	if op == helperipc.OpRemove && !yes {
		// The question comes after the review, and the removal only if
		// the facts asked about are still the same.
		review := app.ReadRemovalReview(app.DaemonCall, name)
		if canPrompt(stdout) {
			writeRemovalReview(stdout, stderr, review)
			shown = review.ProjectIssues
		}
		q := app.ChangeRemoveLabeled(name, review.Label).Question
		if verdict, why := review.Verdict(instance, r.definition); (instance != "" || r.definition != "") && verdict == app.RemovalRefused {
			term.UIErr(stderr, why+". Nothing was removed")
			return 1
		}
		if ok, code := confirmChange(os.Stdin, stdout, stderr, false, "the saved VM "+name, q); !ok {
			return code
		}
		if again := app.ReadRemovalReview(app.DaemonCall, name); !slices.Equal(again.Rows(), review.Rows()) || again.Definition != review.Definition {
			term.UIErr(stderr, "The VM, its storage or its projects changed while the question was open. Nothing was removed",
				"Run the same command again to see the new review")
			return 1
		}
		// The daemon removes only the definition that was reviewed.
		definition = review.Definition
	}
	if definition == "" {
		definition = r.definition
	}
	req := c(name).Req
	req.ExpectedInstance = instance
	req.ExpectedDefinition = definition
	_, ok := lifecycleCall(req, stderr)
	if !ok {
		return 1
	}
	switch op {
	case helperipc.OpPause:
		term.UIOK(stdout, "Paused %s", name)
		term.UINote(stdout, "The VM still uses RAM and keeps its devices. Pausing does not save a snapshot")
	case helperipc.OpResume:
		term.UIOK(stdout, "Resumed %s", name)
	case helperipc.OpRemove:
		term.UIOK(stdout, "Removed the saved VM %s and its policy", name)
		// A disk or vault that stays still holds the guest's host key, and a
		// VM that boots from it again must match the pin. The pin goes only
		// with the last of the VM's storage (scuro ssh -forget drops it).
		if !writeKeptStorage(stdout, name) && forgetPinnedKey(name) {
			term.UINote(stdout, "Removed the saved SSH host key of %s", name)
		}
		removedFromProjects(app.DaemonCall, stdout, stderr, name, shown)
	}
	return 0
}

// writeKeptStorage says which data of a removed VM stays on the host: its vault
// and the disk of an imported VM. They keep the name and the space until removed.
// It reports whether anything may stay: true also when a list cannot be read.
func writeKeptStorage(stdout io.Writer, name string) (kept bool) {
	var rows [][2]string
	var notes []string
	unknown := false
	if r, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpVaults}); err != nil || r.Error != "" {
		unknown = true
	} else {
		for _, v := range r.Vaults {
			if v.Name == name {
				rows = append(rows, [2]string{"Vault", "Kept, " + term.SizeMiB(v.MiB)})
				notes = append(notes, "Delete the vault with scuro vault rm "+name)
			}
		}
	}
	if r, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpDisks, Name: name}); err != nil || r.Error != "" {
		unknown = true
	} else {
		for _, d := range r.Disks {
			switch {
			case d.Name != name:
			case d.Unreadable:
				// No size and no delete command: what the directory holds
				// is not known.
				rows = append(rows, [2]string{"Disk", "Disk record unreadable. Size and reuse are unknown"})
				unknown = true
			default:
				rows = append(rows, [2]string{"Disk", "Kept, " + term.HumanBytes(d.Bytes)})
				notes = append(notes, "Delete the disk with scuro disk rm "+name)
			}
		}
	}
	if len(rows) == 0 {
		return unknown
	}
	term.UIRows(stdout, rows...)
	for _, n := range notes {
		term.UINote(stdout, "%s", n)
	}
	return true
}

var startUsage = SynopsisOf("start")

func startCmd(args []string, stdout, stderr io.Writer) int {
	args, asJSON := jsonFlag(args)
	fs := flag.NewFlagSet("start", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, startUsage+notesOf("start")); WriteFlags(stderr, fs) }
	recover := fs.Bool("recover", false, "start the previous boot while an upgrade is pending")
	file := fs.String("policy", "", "use this original policy file for recovery")
	instance := fs.String("instance", "", "start only this saved VM instance")
	definition := fs.String("definition", "", "start only this saved definition, as ps -a -json reports it")
	dryRun := fs.Bool("dry-run", false, "show the capacity and boot inputs for this start")
	fs.BoolVar(&asJSON, "json", asJSON, "write the start result as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	// An empty ID would be a request without the check that was asked for.
	if fs.NArg() != 1 || (*file != "" && !*recover) || (*dryRun && *recover) || (flagGiven(fs, "definition") && *definition == "") {
		fs.Usage()
		return 2
	}
	req := app.ChangeStartSaved(fs.Arg(0)).Req
	req.ExpectedInstance, req.ExpectedDefinition = *instance, *definition
	if *dryRun {
		req.Op = helperipc.OpStartPlan
		return startPlanCmd(req, asJSON, stdout, stderr)
	}
	if *recover {
		req.VaultUpgrade = helperipc.VaultBootPrevious
		if *file != "" {
			data, err := os.ReadFile(*file)
			if err != nil {
				term.UIErr(stderr, err.Error())
				return 1
			}
			req.Policy = string(data)
		}
	}
	resp, ok := lifecycleCall(req, stderr)
	if !ok {
		return 1
	}
	if asJSON {
		if len(resp.VMs) != 1 || resp.VMs[0].Name != req.Name || resp.VMs[0].Instance == "" {
			term.UIErr(stderr, "Cannot confirm which VM was started. Check it with scuro ps before you remove anything")
			return 1
		}
		return writeJSONObject(stdout, stderr, map[string]any{"action": "start", "name": req.Name, "vm": resp.VMs[0]})
	}
	writeStarted(stdout, resp.VMs, "started")
	if *recover {
		term.UINote(stdout, "This start uses the previous boot. The upgrade stays pending")
	}
	return 0
}

var cloneUsage = SynopsisOf("clone")

func cloneCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("clone", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, cloneUsage+notesOf("clone")); WriteFlags(stderr, fs) }
	image := fs.String("image", "", "boot the copy from this installed image instead of the original's")
	hostname := fs.String("hostname", "", "the copy's hostname (default: made from the label)")
	project := fs.String("project", "", "add the copy to this project by name or path (default: no project)")
	start := fs.Bool("start", false, "start the copy at once")
	definition := fs.String("definition", "", "copy only this saved definition, as ps -a -json reports it")
	base := fs.String("base", "", "save the copy only when it is still what -dry-run showed with this base")
	dryRun := fs.Bool("dry-run", false, "show the copy and whether it can start, and save nothing")
	asJSON := fs.Bool("json", false, "write the result as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	// An empty value would be a request without the check that was asked for.
	// An older daemon ignores a base, but it refuses a definition.
	if fs.NArg() != 2 || (flagGiven(fs, "definition") && *definition == "") ||
		(flagGiven(fs, "base") && (*base == "" || *definition == "" || *hostname == "" || *dryRun)) {
		fmt.Fprint(stderr, cloneUsage)
		return 2
	}
	if *dryRun && *project != "" {
		term.UIErr(stderr, "-dry-run does not check a project", "Leave out -project")
		return 2
	}
	src, label := fs.Arg(0), fs.Arg(1)
	dst, err := app.NewHostname(app.DaemonCall, label, *hostname)
	if err != nil {
		msg, hint := errHint(err)
		term.UIErr(stderr, msg, hint)
		return 1
	}
	req := helperipc.Request{Op: helperipc.OpClone, Name: src, NewName: dst, Label: label, Image: *image, ExpectedDefinition: *definition, ApplyBase: *base}
	result := map[string]any{"action": "clone", "name": dst, "label": label, "source": src}
	if *dryRun {
		return cloneDryRun(req, *start, result, *asJSON, stdout, stderr)
	}
	saved := func() {
		if *asJSON {
			return
		}
		term.UIOK(stdout, "Saved %s as a copy of %s", term.Quote(label), src)
		term.UIRows(stdout, [2]string{"Hostname", dst})
		term.UINote(stdout, "The copy has the policy and the image. It has no memory and no disk")
	}
	done := []string{stepSave}
	var copied string
	save := func() bool {
		resp, ok := lifecycleCall(req, stderr)
		copied = app.SavedDefinition(resp, dst)
		return ok
	}
	if *project != "" {
		change, how := saveInProject(app.DaemonCall, *project, dst, save, saved, stderr)
		switch how {
		case notSaved:
			return 1
		case savedOnly:
			return partialResult(stdout, stderr, *asJSON, result, app.OutcomePartial, done, stepJoin, *project)
		}
		done = append(done, stepJoin)
		if *asJSON {
			result["project"] = change.Project
		} else {
			writeJoined(app.DaemonCall, stdout, stderr, change)
		}
	} else if !save() {
		return 1
	} else {
		saved()
	}
	if copied != "" {
		result["definition"] = copied
	}
	if *start {
		resp, outcome := bootSaved(dst, copied, stderr)
		if resp == nil {
			return partialResult(stdout, stderr, *asJSON, result, outcome, done, stepStart, *project)
		}
		if !*asJSON {
			writeStarted(stdout, resp.VMs, "started")
			return 0
		}
		if len(resp.VMs) != 1 || resp.VMs[0].Name != dst || resp.VMs[0].Instance == "" {
			term.UIErr(stderr, "Cannot confirm which VM was started. Check it with scuro ps before you remove anything")
			return 1
		}
		result["vm"] = resp.VMs[0]
	}
	if *asJSON {
		return writeJSONObject(stdout, stderr, result)
	}
	return 0
}

// cloneDryRun shows the copy that req would save, and its first start.
func cloneDryRun(req helperipc.Request, start bool, result map[string]any, asJSON bool, stdout, stderr io.Writer) int {
	req.Op = helperipc.OpClonePlan
	resp, err := app.DaemonCall(req)
	switch {
	case err != nil:
		app.DaemonUnreachable(stderr, err)
		return 1
	case helperipc.IsOldDaemon(req.Op, resp.Error):
		term.UIErr(stderr, "The running Scuro service is older than this command and cannot preview a clone",
			"Stop the VMs, then restart the services: "+restartServices)
		return 1
	case resp.Error != "":
		term.UIErr(stderr, resp.Error, opHint(req, resp.Error))
		return 1
	case resp.ClonePlan == nil:
		term.UIErr(stderr, "The daemon sent no preview of the copy")
		return 1
	}
	c := resp.ClonePlan
	p, err := policy.Parse([]byte(c.Policy))
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	plan, ok := createPlan(helperipc.Request{Op: helperipc.OpStartPlan, Policy: c.Policy, Image: c.Image}, stderr)
	if !ok {
		return 1
	}
	if asJSON {
		result["dry_run"], result["policy"], result["plan"] = true, p, plan
		result["name"], result["label"], result["source"], result["source_definition"] = c.Name, c.Label, c.Source, c.SourceDefinition
		result["image"], result["login_keys"], result["rules_differ"], result["base"] = c.Image, c.LoginKeys, c.RulesDiffer, c.Base
		if start {
			result["start"] = true
		}
		if rc := writeJSONObject(stdout, stderr, result); rc != 0 {
			return rc
		}
	} else {
		io.WriteString(stdout, ShowPolicy(p))
		fmt.Fprintf(stdout, "Copy of %s\n", term.Clean(c.Source))
		keys := "None"
		if c.LoginKeys > 0 {
			keys = fmt.Sprintf("%d copied. Who has one of these SSH keys can log in to the copy", c.LoginKeys)
		}
		rows := [][2]string{{"Label", term.Clean(c.Label)}, {"Hostname", c.Name}, {"Login Keys", keys}, {"Storage", "New. No memory, vault or disk is copied"}}
		if start {
			rows = append(rows, [2]string{"Start", "At once"})
		}
		term.UIRows(stdout, append(rows, app.StartPlanRows(plan)...)...)
	}
	if c.RulesDiffer {
		term.UIWarn(stderr, "%s runs with other rules than its saved ones. The copy gets the saved ones", c.Source)
	}
	return capacityResult(plan, start, stderr)
}

var renameUsage = SynopsisOf("rename")

// renameCmd changes the label of a VM. The hostname, and so the address,
// the policy, the storage and every project, stay as they are.
func renameCmd(args []string, stdout, stderr io.Writer) int {
	args, asJSON := jsonFlag(args)
	fs := flag.NewFlagSet("rename", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, renameUsage) }
	definition := fs.String("definition", "", "change the label only of this saved definition, as ps -a -json reports it")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	// An empty ID would be a request without the check that was asked for.
	if fs.NArg() != 2 || strings.HasPrefix(fs.Arg(0), "-") || (flagGiven(fs, "definition") && *definition == "") {
		fmt.Fprint(stderr, renameUsage)
		return 2
	}
	name, label := fs.Arg(0), fs.Arg(1)
	if err := policy.CheckLabel(label); err != nil {
		term.UIErr(stderr, "The label "+term.Quote(label)+" cannot be used: "+term.ErrText(err))
		return 1
	}
	old := labelOf(app.DaemonCall, name)
	resp, ok := lifecycleCall(helperipc.Request{Op: helperipc.OpLabel, Name: name, Label: label, ExpectedDefinition: *definition}, stderr)
	if !ok {
		return 1
	}
	if len(resp.VMs) == 1 && resp.VMs[0].Label != "" {
		label = resp.VMs[0].Label
	}
	if asJSON {
		return writeJSONObject(stdout, stderr, map[string]any{"action": "rename", "name": name, "old_label": old, "label": label})
	}
	if old == label {
		term.UIOK(stdout, "%s already has the label %s", name, term.Quote(label))
		return 0
	}
	term.UIOK(stdout, "Changed the label of %s", name)
	term.UIRows(stdout, [2]string{"Label", term.Clean(label)}, [2]string{"Hostname", name}, [2]string{"Address", name + ".scuro"})
	return 0
}

func psCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ps", flag.ContinueOnError)
	fs.Usage = flagUsage(fs, stderr)
	fs.SetOutput(stderr)
	all := fs.Bool("a", false, "also list saved VMs that are stopped")
	verbose := fs.Bool("v", false, "show every column: CID, PID and each security check")
	asJSON := fs.Bool("json", false, "write the list as JSON")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		if err == nil {
			fmt.Fprint(stderr, "Usage: scuro ps [-a] [-v] [-json]\n")
		}
		return 2
	}
	if *asJSON {
		resp, ok := lifecycleCall(helperipc.Request{Op: helperipc.OpList, All: *all}, stderr)
		if !ok {
			return 1
		}
		reportUnread(resp, stderr)
		return writeJSON(stdout, stderr, "vms", resp.VMs)
	}
	return callDaemon(helperipc.Request{Op: helperipc.OpList, All: *all}, *verbose, stdout, stderr)
}

// lifecycleCall sends req to the daemon and reports a failure. Notes from the
// daemon (why a stop was forced, say) are shown as warnings.
func lifecycleCall(req helperipc.Request, stderr io.Writer) (*helperipc.Response, bool) {
	resp, err := app.DaemonCall(req)
	if err != nil {
		app.DaemonUnreachable(stderr, err)
		return nil, false
	}
	if resp.Error != "" {
		term.UIErr(stderr, resp.Error, opHint(req, resp.Error))
		return nil, false
	}
	reportLog(resp, stderr)
	return resp, true
}

// reportUnread names what a list lacks.
func reportUnread(resp *helperipc.Response, stderr io.Writer) {
	for _, u := range resp.Unread {
		term.UIWarn(stderr, "%s", term.ErrText(errors.New(u.Problem)))
	}
}

// reportLog prints the warnings of a daemon reply, one in each line.
func reportLog(resp *helperipc.Response, stderr io.Writer) {
	if resp == nil {
		return
	}
	for _, line := range strings.Split(strings.TrimSpace(resp.Log), "\n") {
		if line = strings.TrimSpace(strings.TrimPrefix(line, "warning:")); line != "" {
			term.UIWarn(stderr, "%s", line)
		}
	}
}

// settleStart waits a short time for the secure channel and the TPM to leave
// Pending, before a start reports them. live is false when the VM stopped in
// that time.
var settleStart = func(v helperipc.VMInfo) (now helperipc.VMInfo, live bool) {
	if v.NoAgent {
		return v, true
	}
	pending := func(v helperipc.VMInfo) bool {
		return v.Channel == "waiting" || v.TPM == helperipc.TPMWaiting
	}
	deadline := time.Now().Add(3 * time.Second)
	delay := 50 * time.Millisecond
	for pending(v) && time.Now().Before(deadline) {
		time.Sleep(min(delay, time.Until(deadline)))
		delay = min(delay*2, 300*time.Millisecond)
		resp, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpList, SkipHealth: true})
		if err != nil || resp.Error != "" {
			break
		}
		at := slices.IndexFunc(resp.VMs, func(x helperipc.VMInfo) bool { return x.Name == v.Name && x.Instance == v.Instance })
		if at < 0 {
			return v, false
		}
		v.Channel, v.ChannelKeyExchange, v.TPM = resp.VMs[at].Channel, resp.VMs[at].ChannelKeyExchange, resp.VMs[at].TPM
	}
	return v, true
}

func writeStarted(stdout io.Writer, vms []helperipc.VMInfo, verb string) {
	for _, v := range vms {
		term.UIOK(stdout, "%s %s", verb, v.Name)
		v, live := settleStart(v)
		if !live {
			// A short workload does this too, so it is not an error.
			term.UIWarn(stdout, "The VM %s has already stopped. Read its log: scuro logs %s", v.Name, v.Name)
			continue
		}
		writeStartSummary(stdout, v)
	}
}

// writeRemovalReview prints what removing a saved VM takes away and keeps.
func writeRemovalReview(w, stderr io.Writer, r app.RemovalReview) {
	fmt.Fprintf(w, "Removal of %s\n", app.LabelAndHost(r.Label, r.Name))
	term.UIRows(w, r.Rows()...)
	for _, n := range r.Notes() {
		term.UINote(w, "%s", n)
	}
	for _, issue := range r.ProjectIssues {
		term.UIWarn(stderr, "%s", issue)
	}
}

// rmArgs is what scuro rm was asked to do.
type rmArgs struct {
	name, instance, definition string
	yes, dryRun                bool
}

// parseRm reads the arguments of scuro rm, -json taken out. The text and
// JSON forms, preview or not, share it, so a wrong option or a missing or
// extra VM fails the same way: usage on standard error and exit status 2.
func parseRm(args []string, usage string, stderr io.Writer) (rmArgs, bool) {
	var r rmArgs
	args, r.yes = takeYes(args)
	fs := flag.NewFlagSet("rm", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	fs.StringVar(&r.instance, "instance", "", "remove only this saved VM instance")
	fs.StringVar(&r.definition, "definition", "", "remove only this saved definition, as rm -dry-run -json reports it")
	fs.BoolVar(&r.dryRun, "dry-run", false, "show what the removal takes away and keeps, and remove nothing")
	if err := fs.Parse(args); err != nil {
		return r, false
	}
	if args = fs.Args(); len(args) != 1 || args[0] == "" || strings.HasPrefix(args[0], "-") {
		fmt.Fprint(stderr, usage)
		return r, false
	}
	r.name = args[0]
	return r, true
}

// parsePause reads the arguments of scuro pause and scuro resume, -json
// taken out.
func parsePause(args []string, usage string, stderr io.Writer) (name, instance string, ok bool) {
	fs := flag.NewFlagSet("pause", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	fs.StringVar(&instance, "instance", "", "act only on the VM instance with this ID")
	if err := fs.Parse(args); err != nil {
		return "", "", false
	}
	name = fs.Arg(0)
	if fs.NArg() != 1 || name == "" || strings.HasPrefix(name, "-") || (flagGiven(fs, "instance") && !validInstance(instance)) {
		fmt.Fprint(stderr, usage)
		return "", "", false
	}
	return name, instance, true
}

// rmDryRun shows the review of scuro rm VM and removes nothing. The exit
// status is 0 only when the removal would go ahead. It is 1 when it would
// be refused (no saved VM has the hostname, the VM is not stopped, or it is
// not the instance or definition given) and when the VM list could not be
// read. The JSON says which, under "verdict".
func rmDryRun(r rmArgs, asJSON bool, stdout, stderr io.Writer) int {
	review := app.ReadRemovalReview(app.DaemonCall, r.name)
	verdict, why := review.Verdict(r.instance, r.definition)
	if asJSON {
		out := review.JSON()
		out["verdict"], out["reason"] = verdict, nilIfBlank(why)
		out["checked_instance"], out["checked_definition"] = nilIfBlank(r.instance), nilIfBlank(r.definition)
		if rc := writeJSONObject(stdout, stderr, out); rc != 0 {
			return rc
		}
	} else {
		writeRemovalReview(stdout, stderr, review)
		term.UINote(stdout, "Nothing was removed")
	}
	switch verdict {
	case app.RemovalEligible:
		return 0
	case app.RemovalRefused:
		hint := ""
		switch {
		case review.State == "":
			hint = "List saved VMs: scuro ps -a"
		case review.State != helperipc.StateStopped:
			hint = "Stop it first: scuro stop @" + r.name
		}
		term.UIErr(stderr, why, hint)
	default:
		term.UIErr(stderr, why, "Check the daemon: scuro doctor")
	}
	return 1
}

// nilIfBlank is null in JSON for an empty string.
func nilIfBlank(s string) any {
	if s == "" {
		return nil
	}
	return s
}
