package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/doctor"
	"scuro/internal/helperipc"
	"scuro/internal/peer"
	"scuro/internal/term"
	"scuro/internal/textsafe"
)

var doctorUsage = usageOf("doctor")

func doctorCmd(args []string, stdout, stderr io.Writer) int {
	args, asJSON := jsonFlag(args)
	checkPeers := len(args) == 1 && (args[0] == "-peers" || args[0] == "--peers")
	if len(args) > 0 && !checkPeers {
		fmt.Fprint(stderr, doctorUsage)
		if args[0] == "-h" || args[0] == "--help" {
			return 0
		}
		return 2
	}
	env, res := app.DoctorResults(checkPeers)
	if checkPeers {
		res = append(res, peerLinkFindings()...)
	}
	if asJSON {
		return writeDoctorJSON(stdout, stderr, osName(), env.Kernel, res)
	}
	fmt.Fprintf(stdout, "%s on %s\n", osName(), env.Kernel)
	var group doctor.Group
	for _, r := range res {
		if g := r.GroupOf(); g != group {
			group = g
			fmt.Fprintln(stdout)
			fmt.Fprintln(stdout, term.Paint(stdout, term.AnsiBold, string(g)))
		}
		switch r.Level {
		case doctor.OK:
			term.UIOK(stdout, "%s", r.Msg)
		case doctor.Warn:
			term.UIWarn(stdout, "%s", r.Msg)
			doctorHint(stdout, r.Hint)
		default:
			term.UIErr(stdout, r.Msg, r.Hint)
		}
	}
	fmt.Fprintln(stdout)
	writeDoctorResult(stdout, res)
	if doctor.Worst(res) == doctor.Bad {
		return 1
	}
	return 0
}

// writeDoctorResult is the last line of scuro doctor: whether VMs can run on
// this host, and how many checks failed or warned.
func writeDoctorResult(w io.Writer, res []doctor.Result) {
	var required, other, warnings int
	for _, r := range res {
		switch {
		case r.Level == doctor.Bad && r.GroupOf() == doctor.Required:
			required++
		case r.Level == doctor.Bad:
			other++
		case r.Level == doctor.Warn:
			warnings++
		}
	}
	switch {
	case required > 0:
		term.UIErr(w, fmt.Sprintf("VMs cannot run on this host: %d required %s failed", required, term.Plural(required, "check", "checks")))
	case other > 0:
		term.UIErr(w, fmt.Sprintf("VMs can run on this host, but %d %s failed", other, term.Plural(other, "check", "checks")))
	case warnings > 0:
		term.UIOK(w, "VMs can run on this host (%d %s)", warnings, term.Plural(warnings, "warning", "warnings"))
	default:
		term.UIOK(w, "VMs can run on this host")
	}
}

// doctorHint prints a hint under a warning, in the same place as under an error.
// A hint can carry a file name, so it is kept to one line of plain text.
func doctorHint(w io.Writer, hint string) {
	if hint != "" {
		fmt.Fprintf(w, "    %s %s\n", term.Paint(w, term.AnsiDim, "Hint:"), term.Sentence(term.Tidy(textsafe.Line(hint))))
	}
}

func osName() string {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "Linux"
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
			return textsafe.Line(strings.Trim(v, `"`))
		}
	}
	return "Linux"
}

// Only an explicit command-line check initiates peer traffic. The dashboard
// refresh remains passive. Use a single time budget for the selected links.
func peerLinkFindings() []doctor.Result {
	st, err := peer.LoadStore(app.FirewallPeersDir)
	if err != nil {
		return nil
	}
	var out []doctor.Result
	deadline := time.Now().Add(10 * time.Second)
	for _, p := range st.Peers {
		if p.Address == "" {
			continue
		}
		remain := time.Until(deadline)
		if remain <= 0 {
			out = append(out, doctor.Result{Level: doctor.Warn, Msg: "Peer check time budget used up", Hint: "Check remaining peers individually with scuro peer ping NAME"})
			break
		}
		resp, err := daemon.CallTimeout(app.DaemonSocket, helperipc.Request{Op: helperipc.OpPeerPing, Name: p.Name}, remain)
		switch {
		case err != nil:
			out = append(out, doctor.Result{Level: doctor.Warn, Msg: "Peer link unconfirmed for " + p.Name, Hint: "Run scuro peer ping " + p.Name})
		case resp.Error != "":
			out = append(out, doctor.Result{Level: doctor.Warn, Msg: "Peer link failed for " + p.Name + ": " + term.Clean(resp.Error), Hint: pingHint(resp.Error)})
		default:
			out = append(out, doctor.Result{Level: doctor.OK, Msg: "Authenticated peer link to " + p.Name})
		}
	}
	return out
}

func writeDoctorJSON(stdout, stderr io.Writer, system, kernel string, res []doctor.Result) int {
	out := []app.DoctorFinding{} // a list in the JSON, also when it is empty
	for _, r := range res {
		level := "error"
		switch r.Level {
		case doctor.OK:
			level = "ok"
		case doctor.Warn:
			level = "warning"
		}
		out = append(out, app.DoctorFinding{Level: level, Message: term.Sentence(term.Tidy(r.Msg)), Hint: term.Sentence(term.Tidy(r.Hint)), Group: app.DoctorGroupKey(r.GroupOf())})
	}
	if rc := writeJSONObject(stdout, stderr, map[string]any{
		"os": system, "kernel": kernel, "ok": doctor.Worst(res) != doctor.Bad, "findings": out,
	}); rc != 0 {
		return rc
	}
	if doctor.Worst(res) == doctor.Bad {
		return 1
	}
	return 0
}
