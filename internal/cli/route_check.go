package cli

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"scuro/internal/app"
	"scuro/internal/policy"
	"scuro/internal/term"
	"scuro/internal/textsafe"
)

// routeEnds reads the arguments of `scuro policy routes`: FILE, or VM=FILE
// to check a file under another VM name. A name not given is the policy's
// own name.
func routeEnds(args []string) ([]app.PolicyEnd, error) {
	var ends []app.PolicyEnd
	files := map[string]string{}
	for _, a := range args {
		vm, file := "", a
		if name, path, ok := strings.Cut(a, "="); ok {
			if _, err := os.Stat(a); err != nil {
				// NAME=FILE. An empty NAME, as from an unset shell
				// variable, is refused: the file's own name is not used
				// in its place.
				if name == "" {
					return nil, &app.HintError{
						Msg:  fmt.Sprintf("%s gives no VM name before =", a),
						Hint: "Give a VM name, as in NAME=" + path + ", or the file alone",
					}
				}
				vm, file = name, path
			}
		}
		p, text, err := policy.Read(file)
		if err != nil {
			msg := term.ErrText(err)
			if name := textsafe.Line(file); !strings.Contains(msg, name) {
				msg = name + ": " + msg
			}
			return nil, &app.HintError{Msg: msg, Hint: policyInputHint(file)}
		}
		switch {
		case vm == "":
			vm = p.Name
		case vm != p.Name:
			// The same rename and checks as scuro create: a reserved name,
			// or a route that now leads to the VM itself, is refused.
			if !policy.ValidName(vm) {
				return nil, fmt.Errorf("%q is not a valid VM name: 1-63 characters of a-z, 0-9 and '-', starting with a letter", vm)
			}
			renamed, err := policy.Rename(text, vm)
			if err == nil {
				p, err = policy.Parse(renamed)
			}
			if err != nil {
				why := term.WithoutComponent(term.ErrText(err))
				if _, list, ok := strings.Cut(why, ":\n  "); ok {
					why = list
				}
				return nil, fmt.Errorf("%s cannot be used as the VM %s:\n  %s", file, vm, why)
			}
		}
		if other, dup := files[vm]; dup {
			return nil, &app.HintError{
				Msg:  fmt.Sprintf("%s and %s are both checked as the VM %s", other, file, vm),
				Hint: "Give one of them another VM name: NAME=" + file,
			}
		}
		files[vm] = file
		ends = append(ends, app.PolicyEnd{VM: vm, File: file, Pol: p})
	}
	return ends, nil
}

// routeCounts counts the rows of each status.
func routeCounts(rows []app.RouteCheck) map[string]int {
	n := map[string]int{}
	for _, r := range rows {
		n[r.Status]++
	}
	return n
}

// policyRoutesCmd checks that the routes between policy files agree at both
// ends, before any VM uses them.
func policyRoutesCmd(args []string, stdout, stderr io.Writer) int {
	args, asJSON := jsonFlag(args)
	for _, a := range args {
		if a == "-h" || a == "-help" || a == "--help" {
			fmt.Fprint(stdout, usageOf("policy routes"))
			return 0
		}
	}
	if len(args) == 0 {
		fmt.Fprint(stderr, usageOf("policy routes"))
		return 2
	}
	ends, err := routeEnds(args)
	if err != nil {
		msg, hint := errHint(err)
		if !strings.Contains(msg, ":\n  ") {
			term.UIErr(stderr, msg, hint)
			return 1
		}
		writePolicyProblems(stderr, msg) // one row for each problem
		if hint != "" {
			doctorHint(stderr, hint)
		}
		return 1
	}
	rows := app.CheckRoutes(ends)
	n := routeCounts(rows)
	status := 0
	if n[app.StatusBlocked] > 0 {
		status = 1
	}
	if asJSON {
		type end struct {
			VM   string `json:"vm"`
			File string `json:"file"`
		}
		var list []end
		for _, e := range ends {
			list = append(list, end{e.VM, e.File})
		}
		if rows == nil {
			rows = []app.RouteCheck{}
		}
		if rc := writeJSONObject(stdout, stderr, map[string]any{"policies": list, "routes": rows,
			"agreed": n[app.CheckAgreed], "blocked": n[app.StatusBlocked], "unknown": n[app.CheckUnknown], "remote": n[app.StatusRemote]}); rc != 0 {
			return rc
		}
		return status
	}
	c := term.Clean // names and notes come from the files
	t := term.NewTable("FROM", "TO", "PORT", "STATUS", "NOTE")
	for _, r := range rows {
		port := strconv.Itoa(r.Port)
		note := r.Note
		if note == "" {
			note = r.LocalText()
		}
		t.AddStyled([]string{c(r.From), c(r.To), port, r.Status, c(app.Dash(note))},
			[]string{"", "", "", app.RouteStyle(r.Status), term.AnsiDim})
	}
	t.Print(stdout)
	if len(rows) > 0 {
		fmt.Fprintln(stdout)
	}
	if status != 0 {
		term.UIErr(stderr, fmt.Sprintf("%d of %s %s blocked", n[app.StatusBlocked], app.CountWord(len(rows), "route", "routes"),
			term.Plural(n[app.StatusBlocked], "is", "are")))
		for _, r := range rows {
			if r.Fix != "" {
				term.UINote(stderr, "In %s, %s", r.FixFile, term.LowerFirst(r.Fix))
			}
		}
		return status
	}
	if len(rows) == 0 {
		term.UIOK(stdout, "Checked %s. They have no routes", app.CountWord(len(ends), "file", "files"))
		return 0
	}
	term.UIOK(stdout, "Checked %s", app.CountWord(len(rows), "route", "routes"))
	rowsOut := [][2]string{{"Agreed", strconv.Itoa(n[app.CheckAgreed])}}
	if n[app.CheckUnknown] > 0 {
		rowsOut = append(rowsOut, [2]string{"Unknown", strconv.Itoa(n[app.CheckUnknown])})
	}
	if n[app.StatusRemote] > 0 {
		rowsOut = append(rowsOut, [2]string{"Remote", strconv.Itoa(n[app.StatusRemote])})
	}
	term.UIRows(stdout, rowsOut...)
	return 0
}
