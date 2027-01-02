package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

func imagesRecover(args []string, in io.Reader, out, errout io.Writer) int {
	return imagesWork("recover", args, in, out, errout)
}

func imagesWork(action string, args []string, in io.Reader, out, errout io.Writer) int {
	yes, asJSON, image := false, false, ""
	for _, a := range args {
		switch a {
		case "-h", "--help":
			fmt.Fprint(out, imagesUsage)
			return 0
		case "-y":
			yes = true
		case "-json", "--json":
			asJSON = true
		default:
			if strings.HasPrefix(a, "-") || image != "" || !helperipc.ValidImageName(a) {
				fmt.Fprint(errout, imagesUsage)
				return 2
			}
			image = a
		}
	}
	if action == "reconcile" && image == "" {
		fmt.Fprint(errout, imagesUsage)
		return 2
	}
	if os.Geteuid() != 0 {
		operation := "scuro image recover"
		if action == "reconcile" {
			operation = "scuro image reconcile"
		}
		term.UIErr(errout, operation+" requires root", "Run: sudo scuro image "+action+" "+strings.Join(args, " "))
		return 1
	}
	if !yes {
		if asJSON || !canPrompt(out) {
			term.UIErr(errout, "Run in a terminal to confirm, or add -y")
			return 2
		}
		scope := "all images"
		if image != "" {
			scope = "image " + image
		}
		prompt := "Remove the files that interrupted image operations left for " + scope + "? Files that a running operation or an encrypted vault needs stay."
		if action == "reconcile" {
			prompt = "Check the interrupted updates of " + scope + " and record the release that is installed? No files are removed."
		}
		if !confirmYes(in, out, prompt) {
			term.UINote(out, "Nothing was changed")
			return 0
		}
	}
	op := helperipc.OpImageRecover
	if action == "reconcile" {
		op = helperipc.OpImageReconcile
	}
	resp, err := app.DaemonCall(helperipc.Request{Op: op, Image: image})
	if err != nil {
		app.DaemonUnreachable(errout, err)
		return 1
	}
	if asJSON {
		if err := json.NewEncoder(out).Encode(resp); err != nil {
			term.UIErr(errout, err.Error())
			return 1
		}
	} else {
		removed, active, retained, reconciled := 0, 0, 0, 0
		for _, r := range resp.ImageRecovery {
			switch r.State {
			case "removed":
				removed++
			case "active":
				active++
			case "reconciled":
				reconciled++
				fmt.Fprintf(out, "%s: %s\n", r.Path, r.Reason)
			default:
				retained++
				fmt.Fprintf(out, "Kept %s: %s\n", r.Path, r.Reason)
			}
		}
		summary := fmt.Sprintf("Removed %d directories of interrupted image operations. Kept %d in use and %d that are needed or that could not be checked", removed, active, retained)
		if action == "reconcile" {
			summary = fmt.Sprintf("Finished %d interrupted updates. %d are still in progress, and %d could not be finished. No files were removed", reconciled, active, retained)
		}
		if resp.Error != "" {
			term.UIWarn(out, "%s", summary)
		} else {
			term.UIOK(out, "%s", summary)
		}
	}
	if resp.Error != "" {
		term.UIErr(errout, resp.Error)
		return 1
	}
	return 0
}
