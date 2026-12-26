package cli

import (
	"fmt"
	"io"
	"strconv"

	"scuro/internal/app"
	"scuro/internal/term"
)

func projectList(be app.Backend, asJSON bool, stdout, stderr io.Writer) int {
	rows, issues := app.ScanProjects(be)
	if asJSON {
		if writeJSONObject(stdout, stderr, map[string]any{"projects": rows, "issues": issues}) != 0 {
			return 1
		}
	} else {
		if len(rows) == 0 && len(issues) == 0 {
			fmt.Fprintln(stdout, "No projects")
		}
		if len(rows) > 0 {
			t := term.NewTable("PROJECT", "CHECK", "MEMBERS", "ROUTES")
			for _, r := range rows {
				t.AddStyled([]string{term.Clean(r.Name), r.Status, strconv.Itoa(len(r.Members)), strconv.Itoa(r.Routes)},
					[]string{"", app.ResultStyle(r.Status), "", ""})
			}
			t.Print(stdout)
		}
		for _, issue := range issues {
			term.UIErr(stderr, issue)
		}
	}
	if len(issues) > 0 {
		return 1
	}
	return 0
}
