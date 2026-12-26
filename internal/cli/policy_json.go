package cli

import (
	"fmt"
	"io"

	"scuro/internal/policy"
	"scuro/internal/term"
)

// policyJSON is `scuro policy check -json` and `scuro policy show -json`, for
// scripts and agents that write a policy and want to know whether it is valid
// and what it says, before asking for a VM.
//
// check prints {"files": [{"file", "valid", "name", "error"}]} and exits 1 if
// any file is not valid. show prints {"policy": ..., "hash": ...}, and for a VM
// also "name", "running" and "saved_differs".
func policyJSON(args []string, stdout, stderr io.Writer) int {
	switch args[0] {
	case "check":
		if len(args) < 2 {
			fmt.Fprint(stderr, policyUsage)
			return 2
		}
		type result struct {
			File  string `json:"file"`
			Valid bool   `json:"valid"`
			Name  string `json:"name,omitempty"`
			Error string `json:"error,omitempty"`
		}
		var out []result
		bad := false
		for _, f := range args[1:] {
			p, err := policy.Load(f)
			if err != nil {
				bad = true
				out = append(out, result{File: f, Error: term.ErrText(err)})
				continue
			}
			out = append(out, result{File: f, Valid: true, Name: p.Name})
		}
		if rc := writeJSON(stdout, stderr, "files", out); rc != 0 {
			return rc
		}
		if bad {
			return 1
		}
		return 0
	default: // show
		if len(args) != 2 {
			fmt.Fprint(stderr, policyUsage)
			return 2
		}
		if policyOfVM(args[1]) {
			p, row, ok := readVMPolicy(args[1], stderr)
			if !ok {
				return 1
			}
			return writeJSONObject(stdout, stderr, map[string]any{"policy": p, "hash": p.Hash(),
				"name": row.Name, "running": row.Running, "saved_differs": row.SavedDiffers})
		}
		path, err := ResolvePolicy(args[1])
		if err != nil {
			term.UIErr(stderr, term.ErrText(err), policyShowHint)
			return 1
		}
		p, err := policy.Load(path)
		if err != nil {
			term.UIErr(stderr, term.ErrText(err), "Check the file: scuro policy check "+path)
			return 1
		}
		return writeJSONObject(stdout, stderr, map[string]any{"policy": p, "hash": p.Hash()})
	}
}
