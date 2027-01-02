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
	instance := fs.String("instance", "", "change only the VM instance with this ID")
	operands, err := parseAnywhere(fs, rest)
	if err != nil {
		return 2
	}
	network := action == helperipc.ControlNetworkBlock || action == helperipc.ControlNetworkRestore
	if len(operands) > 1 || (len(operands) == 1 && (!network || *all)) || (action == "" && *yes) ||
		(flagGiven(fs, "instance") && (len(operands) != 1 || !validInstance(*instance))) {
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
	if len(operands) == 1 {
		return controlVMNetwork(operands[0], *instance, action == helperipc.ControlNetworkBlock, *yes, *asJSON, stdin, stdout, stderr)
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

// controlVMNetwork blocks or restores the network of one running VM.
func controlVMNetwork(operand, instance string, block, yes, asJSON bool, stdin io.Reader, stdout, stderr io.Writer) int {
	name, err := resolveName(operand)
	if err != nil {
		msg, hint := errHint(err)
		term.UIErr(stderr, msg, hint)
		return 1
	}
	v, ok := sshVM(name, stderr)
	if !ok {
		return 1
	}
	c := app.ChangeVMNetwork(v, block)
	if instance != "" {
		c.Req.ExpectedInstance = instance
	}
	if !yes && !confirmYes(stdin, stdout, c.Question) {
		term.UINote(stdout, "Nothing was changed")
		return 0
	}
	r, err := app.DaemonCall(c.Req)
	if err != nil {
		app.DaemonUnreachable(stderr, err)
		return 1
	}
	if asJSON && r.Control != nil {
		s, err := jsonFields(r.Control)
		if err != nil {
			term.UIErr(stderr, "Cannot write the JSON output: "+term.ErrText(err))
			return 1
		}
		if rc := writeJSONObject(stdout, stderr, map[string]any{"action": c.Req.ControlAction, "name": v.Name, "instance": c.Req.ExpectedInstance,
			"complete": r.Error == "", "error": r.Error, "control": s}); rc != 0 {
			return rc
		}
	}
	switch {
	case helperipc.IsOldDaemon(c.Req.Op, r.Error):
		term.UIErr(stderr, "The running Scuro service is older than this command and cannot block the network of one VM",
			"Stop the VMs, then restart the services: "+restartServices)
		return 1
	case r.Error != "":
		term.UIErr(stderr, r.Error)
		return 1
	case r.Control == nil:
		term.UIErr(stderr, "The daemon did not return the state of the controls")
		return 1
	case asJSON:
	case !block && r.Control.TrafficBlocked:
		term.UIOK(stdout, "%s. Another network block stays in place", c.Done)
	default:
		term.UIOK(stdout, "%s", c.Done)
	}
	return 0
}

// jsonFields is v as the fields of a JSON object.
func jsonFields(v any) (map[string]any, error) {
	fields := map[string]any{}
	b, err := json.Marshal(v)
	if err == nil {
		err = json.Unmarshal(b, &fields)
	}
	return fields, err
}

// writeControlJSON prints the state of the controls. After a change it also has
// the action, and problem when the change is not complete. The state is then
// the one that the attempt left behind, with the reason for each VM.
func writeControlJSON(stdout, stderr io.Writer, action, problem string, s *helperipc.ControlStatus) int {
	fields, err := jsonFields(s)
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
		if v.NetworkBlocked {
			line += "  Network blocked"
			if v.NetworkByRoot {
				line += " by root"
			}
		}
		if v.Problem != "" {
			line += "  " + term.Clean(v.Problem)
		}
		fmt.Fprintln(w, line)
	}
}
