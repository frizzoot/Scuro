package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"scuro/internal/app"
	"scuro/internal/term"
)

func projectManage(be app.Backend, args []string, out, errs io.Writer) int {
	op, args := args[0], args[1:]
	usage := func() int { fmt.Fprint(errs, usageOf("project "+op)); return 2 }
	fail := func(err error) int {
		msg, hint := errHint(err)
		var h interface{ Hint() string }
		if errors.As(err, &h) {
			hint = h.Hint()
		}
		term.UIErr(errs, msg, hint)
		return 1
	}
	switch op {
	case "create":
		args, asJSON := jsonFlag(args)
		if len(args) != 1 {
			return usage()
		}
		path, err := app.CreateEmptyProject(args[0])
		if err != nil {
			return fail(err)
		}
		if asJSON {
			return writeJSONObject(out, errs, map[string]any{"action": "project create", "project": args[0], "path": path})
		}
		term.UIOK(out, "Created the project %s", args[0])
		writeNoteRows(out, [][2]string{{"Directory", term.Clean(app.HomeShort(filepath.Dir(path)))}})
	case "init":
		fs := flag.NewFlagSet("project init", flag.ContinueOnError)
		fs.SetOutput(errs)
		fs.Usage = flagUsage(fs, errs)
		preview := fs.Bool("dry-run", false, "print the project without saving it")
		files, err := parseAnywhere(fs, args)
		if err != nil {
			return 2
		}
		return projectInit(".", files, *preview, out, errs)
	case "ls":
		rest, asJSON := jsonFlag(args)
		if len(rest) != 0 {
			return usage()
		}
		return projectList(be, asJSON, out, errs)
	case "check", "show":
		rest, asJSON := jsonFlag(args)
		if len(rest) > 1 {
			return usage()
		}
		path, err := app.ResolveProject(firstArg(rest))
		if err != nil {
			msg, hint := errHint(err)
			term.UIErr(errs, msg, hint)
			return 2
		}
		if op == "check" {
			return projectCheck(be, path, asJSON, out, errs)
		}
		r := app.ReadProject(path, be)
		if r.Status == app.AccessInvalid {
			term.UIErr(errs, term.Sentence(r.Problem))
			return 2
		}
		if asJSON {
			return writeJSONObject(out, errs, map[string]any{"project": r})
		}
		writeProjectShow(out, r)
	case "add":
		rest, how, code := projectChangeArgs(op, args, nil, errs)
		if code != 0 {
			return code
		}
		if len(rest) != 2 {
			return usage()
		}
		vm, err := ResolveVM(be, rest[1])
		if err != nil {
			return fail(err)
		}
		change, err := app.AddProjectVM(be, rest[0], vm.Name, how.ProjectRun)
		switch {
		case err != nil:
			return fail(err)
		case how.json:
			return writeProjectChange(be, out, errs, op, change, how.DryRun)
		case how.DryRun:
			term.UIOK(out, "Checked %s for %s. Nothing was saved", vm.Name, term.Clean(change.Project))
			writeNoteRows(out, change.Rows())
			warnBlocked(errs, change.Blocked)
		default:
			writeJoined(be, out, errs, change)
		}
	case "accept":
		rest, how, code := projectChangeArgs(op, args, nil, errs)
		if code != 0 {
			return code
		}
		if len(rest) > 1 {
			return usage()
		}
		change, err := app.AcceptProject(be, firstArg(rest), how.ProjectRun)
		if err != nil {
			return fail(err)
		}
		if how.json {
			return writeProjectChange(be, out, errs, op, change, how.DryRun)
		}
		switch {
		case !change.Changed():
			fmt.Fprintf(out, "Nothing was changed. %s already matches the policies\n", term.Clean(change.Project))
		case how.DryRun:
			writeFoundChanges(out, change)
		default:
			term.UIOK(out, "Updated %s to match the policies", term.Clean(change.Project))
			writeChecked(be, out, errs, change)
			return 0
		}
		warnBlocked(errs, change.Blocked)
	case "remove":
		var yes *bool
		rest, how, code := projectChangeArgs(op, args, func(fs *flag.FlagSet) {
			yes = fs.Bool("y", false, "remove the member without asking, even when access stays")
		}, errs)
		if code != 0 {
			return code
		}
		if len(rest) != 2 {
			return usage()
		}
		if how.json && !how.DryRun && !*yes {
			term.UIErr(errs, "-json needs -dry-run or -y", "A removal with -json does not ask")
			return 2
		}
		var err error
		if rest[1], err = ResolveMember(be, rest[0], rest[1], false); err != nil {
			return fail(err)
		}
		if !*yes && !how.DryRun {
			review, err := app.RemoveMember(be, rest[0], rest[1], app.ProjectRun{DryRun: true, Base: how.Base})
			if err != nil {
				return fail(err)
			}
			if review.Stays.Remains() {
				if canPrompt(out) {
					writeMemberReview(out, *review.Stays)
				}
				q := fmt.Sprintf("Remove %s from %s? Its access stays as listed.", review.Name, term.Clean(review.Project))
				ok, code := confirmAction(os.Stdin, out, errs, false, "Access stays after this removal. Run it in a terminal to confirm, or add -y", "Nothing was changed", q)
				if !ok {
					return code
				}
				// Remove only what was reviewed.
				how.Base = review.Base
			}
		}
		change, err := app.RemoveMember(be, rest[0], rest[1], how.ProjectRun)
		if err != nil {
			return fail(err)
		}
		if how.json {
			return writeProjectChange(be, out, errs, op, change, how.DryRun)
		}
		if how.DryRun {
			writeMemberReview(out, *change.Stays)
			term.UINote(out, "Nothing was changed")
			return 0
		}
		term.UIOK(out, "Removed %s from %s", change.Name, term.Clean(change.Project))
		term.UINote(out, "Its policy was not changed")
		writeChecked(be, out, errs, change)
	case "delete":
		return projectDelete(be, args, out, errs, fail)
	case "rename":
		args, asJSON := jsonFlag(args)
		if len(args) != 2 {
			return usage()
		}
		old, err := app.ResolveProject(args[0])
		if err != nil {
			return fail(err)
		}
		path, err := app.RenameProject(args[0], args[1])
		if err != nil {
			return fail(err)
		}
		if asJSON {
			return writeJSONObject(out, errs, map[string]any{"action": "project rename", "old_project": app.ProjectName(old), "project": args[1], "path": path})
		}
		term.UIOK(out, "Renamed the project to %s", args[1])
		writeNoteRows(out, [][2]string{{"Directory", term.Clean(app.HomeShort(filepath.Dir(path)))}})
	case "connect", "disconnect":
		rest, how, code := projectChangeArgs(op, args, nil, errs)
		if code != 0 {
			return code
		}
		if len(rest) != 4 {
			return usage()
		}
		port, err := strconv.Atoi(rest[3])
		if err != nil || port < 1 || port > 65535 {
			return fail(errors.New("use a port from 1 to 65535"))
		}
		connect := op == "connect"
		from, err := ResolveMember(be, rest[0], rest[1], !connect)
		if err != nil {
			return fail(err)
		}
		to, err := ResolveMember(be, rest[0], rest[2], !connect)
		if err != nil {
			return fail(err)
		}
		change, err := app.ConnectMembers(be, rest[0], from, to, port, connect, how.ProjectRun)
		if err != nil {
			return failPartly(op, change, err, how.json, out, errs, fail)
		}
		if how.json {
			return writeProjectChange(be, out, errs, op, change, how.DryRun)
		}
		if !change.Changed() {
			state := "already allow"
			if !connect {
				state = "do not allow"
			}
			fmt.Fprintf(out, "Nothing was changed. The policies %s %s to %s on port %d\n", state, from, to, port)
			return 0
		}
		if how.DryRun {
			writeFoundChanges(out, change)
			return 0
		}
		if connect {
			term.UIOK(out, "Connected %s to %s on port %d in %s", from, to, port, term.Clean(change.Project))
		} else {
			term.UIOK(out, "Disconnected %s from %s on port %d in %s", from, to, port, term.Clean(change.Project))
		}
		writeChecked(be, out, errs, change)
	default:
		fmt.Fprint(errs, usageOf("project"))
		return 2
	}
	return 0
}

// projectChangeRun is how a project command that changes something runs.
type projectChangeRun struct {
	app.ProjectRun
	json bool
}

// projectChangeArgs reads the options that every such command has, and those
// that more adds. code is not 0 when the command must end with it.
func projectChangeArgs(op string, args []string, more func(*flag.FlagSet), errs io.Writer) (rest []string, how projectChangeRun, code int) {
	fs := flag.NewFlagSet("project "+op, flag.ContinueOnError)
	fs.SetOutput(errs)
	fs.Usage = flagUsage(fs, errs)
	fs.BoolVar(&how.DryRun, "dry-run", false, "show the change, and save nothing")
	fs.BoolVar(&how.json, "json", false, "print the change as JSON")
	fs.StringVar(&how.Base, "base", "", "make only the change that -dry-run -json reported with this base value")
	if more != nil {
		more(fs)
	}
	rest, err := parseAnywhere(fs, args)
	if err != nil {
		return nil, how, 2
	}
	if !checkBaseFlag(fs, how.Base, how.DryRun, errs) {
		return nil, how, 2
	}
	return rest, how, 0
}

// checkBaseFlag refuses a -base that cannot be the base of a review. An empty
// one is a mistake in the caller, never a change without the check.
func checkBaseFlag(fs *flag.FlagSet, base string, dryRun bool, errs io.Writer) bool {
	if flagGiven(fs, "base") && (dryRun || !validReviewBase(base)) {
		term.UIErr(errs, "-base needs the base value that -dry-run -json reported, and cannot be used with -dry-run. Nothing was changed")
		return false
	}
	return true
}

// writeFoundChanges prints a preview.
func writeFoundChanges(out io.Writer, change app.ProjectChange) {
	term.UIOK(out, "Found %s for %s. Nothing was saved", app.CountWord(change.Count(), "change", "changes"), term.Clean(change.Project))
	writeNoteRows(out, change.Rows())
}

// writeProjectChange writes a change, or a preview, as JSON. After a change
// it says what the check of the project gives.
func writeProjectChange(be app.Backend, out, errs io.Writer, op string, change app.ProjectChange, dryRun bool) int {
	result := change.JSON(op, dryRun)
	if !dryRun {
		result["project_check"] = app.ReadProject(change.Path, be).Status
	}
	return writeJSONObject(out, errs, result)
}

// failPartly reports a change that failed. With -json, one that stopped
// halfway also writes what was done.
func failPartly(op string, change app.ProjectChange, err error, asJSON bool, out, errs io.Writer, fail func(error) int) int {
	code := fail(err)
	var part *app.PartialError
	if !errors.As(err, &part) {
		return code
	}
	outcome := app.OutcomePartial
	if part.Unknown {
		outcome = app.OutcomeUnknown
	}
	completed := []string{}
	for _, n := range part.Saved {
		completed = append(completed, "policy:"+n)
	}
	return partialResult(out, errs, asJSON, change.JSON(op, false), outcome, completed, part.Step, "")
}

func firstArg(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[0]
}

// writeProjectShow prints a project: its facts, its members, the routes it
// lists and the notes that explain a check that did not pass.
func writeProjectShow(out io.Writer, r app.ProjectResult) {
	term.WriteRows(out, [][2]string{{"Project", term.Clean(r.Name)}, {"Directory", term.Clean(app.HomeShort(filepath.Dir(r.Path)))}, {"Check", r.Status}})
	fmt.Fprintln(out)
	if len(r.Members) == 0 {
		fmt.Fprintln(out, "No members")
	} else {
		t := term.NewTable("MEMBER", "TYPE", "POLICY")
		for _, m := range r.Members {
			t.Add(term.Clean(m.Name), m.KindLabel(), term.Clean(m.PolicyLabel()))
		}
		t.Print(out)
	}
	fmt.Fprintln(out)
	t := term.NewTable("FROM", "TO", "PORT")
	var host []string
	for _, c := range r.Checks {
		switch {
		case !c.Listed:
		case c.Check == app.CheckHostExec:
			host = append(host, c.To)
		default:
			t.Add(term.Clean(c.From), term.Clean(c.To), strconv.Itoa(c.Port))
		}
	}
	if r.Routes == 0 {
		fmt.Fprintln(out, "No routes")
	} else {
		t.Print(out)
	}
	if len(host) > 0 {
		fmt.Fprintln(out)
		term.WriteRows(out, [][2]string{{"Host Exec", app.JoinNames(host)}})
	}
	if notes := r.Notes(); r.Status != app.AccessPass && len(notes) > 0 {
		fmt.Fprintln(out)
		for _, n := range notes {
			fmt.Fprintln(out, term.Sentence(n))
		}
	}
}
