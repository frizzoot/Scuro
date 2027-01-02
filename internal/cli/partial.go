package cli

import (
	"errors"
	"io"
	"maps"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// The steps of a command that saves a new VM, in order, as a partial
// result names them.
const (
	stepSave  = "save"  // the daemon saved the definition
	stepJoin  = "join"  // the project file lists the VM
	stepStart = "start" // the daemon started the VM
)

// partialResult writes, for -json, what a command that saved a VM and then
// failed left behind: the steps confirmed done and the step that failed.
// result is the command's success object so far; a project it names is
// confirmed membership, and project_requested is the project asked for. A
// script reads the exit status first: this is always exit 1, and a launcher
// must not wait for a guest. Without -json the words on stderr say it.
func partialResult(stdout, stderr io.Writer, asJSON bool, result map[string]any, outcome string, completed []string, failed, project string) int {
	if !asJSON {
		return 1
	}
	out := maps.Clone(result)
	delete(out, "vm")
	delete(out, "project_check")
	out["outcome"], out["completed"], out["failed_step"] = outcome, completed, failed
	if project != "" {
		out["project_requested"] = project
	}
	writeJSONObject(stdout, stderr, out)
	return 1
}

// bootSaved is BootDefinition for scuro create: on a refusal it says that
// the VM stays saved and stopped; when no answer came, that the start may
// have happened.
func bootSaved(name, definition string, stderr io.Writer) (*helperipc.Response, string) {
	resp, outcome, err := app.BootDefinition(app.DaemonCall, name, definition)
	switch {
	case err == nil:
		reportLog(resp, stderr)
		return resp, ""
	case errors.Is(err, app.ErrNoDefinition):
		term.UIErr(stderr, "The daemon did not identify the saved VM. Nothing was started")
		term.UINote(stderr, "The VM stays saved and stopped. Start it with scuro start @%s", name)
	case resp == nil:
		app.DaemonUnreachable(stderr, err)
		term.UINote(stderr, "Scuro saved the VM but could not confirm startup. Run scuro ps -a before trying to start it again")
	case resp.Error != "":
		term.UIErr(stderr, resp.Error, opHint(app.ChangeStartSaved(name).Req, resp.Error))
		term.UINote(stderr, "The VM stays saved and stopped. Start it with scuro start @%s once the problem is fixed", name)
	default:
		reportLog(resp, stderr)
		term.UIErr(stderr, "Cannot confirm that the started VM is the saved one. Check it with scuro ps -a before you remove anything")
	}
	return nil, outcome
}
