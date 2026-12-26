package cli

import (
	"io"

	"scuro/internal/app"
	"scuro/internal/term"
)

// projectCheck prints the check of the project at path and returns its exit
// status.
func projectCheck(be app.Backend, path string, asJSON bool, stdout, stderr io.Writer) int {
	r := app.ReadProject(path, be)
	if r.Status == app.AccessInvalid {
		term.UIErr(stderr, term.Sentence(r.Problem))
		return 2
	}
	if asJSON {
		if writeJSONObject(stdout, stderr, map[string]any{"project": r}) != 0 {
			return 2
		}
		return r.ExitCode()
	}
	r.WriteChecks(stdout)
	r.WriteSummary(stdout, stderr)
	return r.ExitCode()
}
