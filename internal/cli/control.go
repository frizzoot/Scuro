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
	asJSON := fs.Bool("json", false, "print status as JSON")
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if fs.NArg() != 0 || (action != "" && *asJSON) || (action == "" && *yes) {
		fmt.Fprint(stderr, controlUsage)
		return 2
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
		term.UIErr(stderr, "The daemon does not support workload controls. Update the installation")
		return 1
	}
	if action != "" {
		if !r.Control.Durable {
			term.UIErr(stderr, "Controls require a durable daemon state directory")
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
		if r.Error != "" {
			if r.Control != nil {
				writeControlStatus(stdout, r.Control)
			}
			term.UIErr(stderr, r.Error)
			return 1
		}
		term.UIOK(stdout, "%s", app.ControlDone(action))
		return 0
	}
	if *asJSON {
		if err := json.NewEncoder(stdout).Encode(r.Control); err != nil {
			term.UIErr(stderr, err.Error())
			return 1
		}
	} else {
		writeControlStatus(stdout, r.Control)
	}
	return 0
}

// writeControlStatus prints the controls as aligned `Label  Value` rows, the
// same shape as the rows under a start, then one row per VM in scope.
func writeControlStatus(w io.Writer, s *helperipc.ControlStatus) {
	scope := "My Workloads"
	if s.All {
		scope = "Whole Host"
	}
	rows := [][2]string{{"Scope", scope}, {"Networking", app.ControlNetworkText(s)}, {"VMs", app.ControlVMText(s)}}
	if s.HostNetwork || s.HostVMs {
		rows = append(rows, [2]string{"Administrator", "Active"})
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
