package cli

import (
	"fmt"
	"io"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

func startPlanCmd(req helperipc.Request, asJSON bool, stdout, stderr io.Writer) int {
	resp, ok := lifecycleCall(req, stderr)
	if !ok {
		return 1
	}
	plan := resp.StartPlan
	if plan == nil {
		term.UIErr(stderr, "The daemon did not return a start plan")
		return 1
	}
	if asJSON {
		if rc := writeJSONObject(stdout, stderr, map[string]any{"plan": plan}); rc != 0 {
			return rc
		}
	} else {
		fmt.Fprintf(stdout, "Start plan for %s\n", term.Clean(plan.Name))
		term.UIRows(stdout, app.StartPlanRows(plan)...)
	}
	for _, problem := range plan.Capacity.Problems {
		term.UIErr(stderr, problem)
	}
	if len(plan.Capacity.Problems) != 0 {
		return 1
	}
	return 0
}
