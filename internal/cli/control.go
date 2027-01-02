package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

var controlUsage = usageOf("control")

func controlCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	action := ""
	rest := args
	if len(args) > 0 && args[0] == "status" {
		rest = args[1:]
	} else if len(args) >= 2 {
		action = args[0] + "-" + args[1]
		rest = args[2:]
		switch action {
		case helperipc.ControlNetworkBlock, helperipc.ControlNetworkRestore, helperipc.ControlVMsPause, helperipc.ControlVMsResume:
		default:
			fmt.Fprint(stderr, controlUsage)
			return 2
		}
	} else {
		fmt.Fprint(stderr, controlUsage)
		return 2
	}
	fs := flag.NewFlagSet("control", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, controlUsage) }
	all := fs.Bool("all", false, "affect the whole host (root only)")
	yes := fs.Bool("y", false, "confirm this change without prompting")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if fs.NArg() != 0 || (action == "" && *yes) {
		fmt.Fprint(stderr, controlUsage)
		return 2
	}
	if action != "" && *asJSON && !*yes {
		term.UIErr(stderr, "-json needs -y", "A change with -json does not ask")
		return 1
	}
	inputFile, terminal := stdin.(*os.File)
	terminal = terminal && term.IsTTY(inputFile)
	if action != "" && !*yes && !terminal {
		term.UIErr(stderr, "Confirmation needs a terminal", "Confirm without a prompt: add -y")
		return 1
	}
	r, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpControlStatus, All: *all})
	if err != nil {
		app.DaemonUnreachable(stderr, err)
		return 1
	}
	if r.Error != "" {
		term.UIErr(stderr, r.Error)
		return 1
	}
	if r.Control == nil {
		term.UIErr(stderr, "The daemon is too old for the network block and VM pause. Update Scuro")
		return 1
	}
	if action != "" {
		if !r.Control.Durable {
			term.UIErr(stderr, "The daemon has no state directory, so it cannot keep a network block or VM pause")
			return 1
		}
		if !*yes && !confirmYes(stdin, stdout, app.ControlQuestion(action, r.Control)) {
			term.UINote(stdout, "Nothing was changed")
			return 0
		}
		r, err = app.DaemonCall(app.ChangeControl(action, *all).Req)
		if err != nil {
			app.DaemonUnreachable(stderr, err)
			return 1
		}
		if *asJSON && r.Control != nil {
			if rc := writeControlJSON(stdout, stderr, action, r.Error, r.Control); rc != 0 {
				return rc
			}
		}
		if r.Error != "" {
			if r.Control != nil && !*asJSON {
				writeControlStatus(stdout, r.Control)
			}
			term.UIErr(stderr, r.Error)
			return 1
		}
		if *asJSON {
			if r.Control == nil {
				term.UIErr(stderr, "The daemon did not return the state of the controls")
				return 1
			}
			return 0
		}
		term.UIOK(stdout, "%s", app.ControlDone(action))
		return 0
	}
	if *asJSON {
		return writeControlJSON(stdout, stderr, "", "", r.Control)
	}
	writeControlStatus(stdout, r.Control)
	return 0
}

// writeControlJSON prints the state of the controls. After a change it also has
// the action, and problem when the change is not complete. The state is then
// the one that the attempt left behind, with the reason for each VM.
func writeControlJSON(stdout, stderr io.Writer, action, problem string, s *helperipc.ControlStatus) int {
	b, err := json.Marshal(s)
	fields := map[string]any{}
	if err == nil {
		err = json.Unmarshal(b, &fields)
	}
	if err != nil {
		term.UIErr(stderr, "Cannot write the JSON output: "+term.ErrText(err))
		return 1
	}
	if action != "" {
		fields = map[string]any{"action": action, "complete": problem == "", "error": problem, "control": fields}
	}
	return writeJSONObject(stdout, stderr, fields)
}

// writeControlStatus prints the controls as aligned `Label  Value` rows, the
// same shape as the rows under a start, then one row per VM in scope.
func writeControlStatus(w io.Writer, s *helperipc.ControlStatus) {
	scope := "My VMs"
	if s.All {
		scope = "Whole Host"
	}
	rows := [][2]string{{"Scope", scope}, {"Networking", app.ControlNetworkText(s)}, {"VMs", app.ControlVMText(s)}}
	if s.HostNetwork || s.HostVMs {
		rows = append(rows, [2]string{"Root Control", "Active"})
	}
	if s.Unknown > 0 {
		rows = append(rows, [2]string{"Unknown Owner", fmt.Sprintf("%d %s", s.Unknown, term.Plural(s.Unknown, "VM", "VMs"))})
	}
	if s.Problem != "" {
		rows = append(rows, [2]string{"Problem", term.Clean(s.Problem)})
	}
	term.WriteRows(w, rows)
	width := 0
	for _, v := range s.VM {
		width = max(width, len(term.Clean(v.Name)))
	}
	for _, v := range s.VM {
		line := fmt.Sprintf("    %-*s  %s", width, term.Clean(v.Name), app.Shown(term.Clean(v.State)))
		if v.Problem != "" {
			line += "  " + term.Clean(v.Problem)
		}
		fmt.Fprintln(w, line)
	}
}
