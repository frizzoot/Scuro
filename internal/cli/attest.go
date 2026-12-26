package cli

import (
	"fmt"
	"io"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
	"scuro/internal/tpm"
)

var attestUsage = usageOf("attest")

func attestCmd(args []string, stdout, stderr io.Writer) int {
	quickOnly := false
	if len(args) == 2 && args[0] == "-quote-only" {
		quickOnly, args = true, args[1:]
	}
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		fmt.Fprint(stderr, attestUsage)
		return 2
	}
	name := args[0]
	resp, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpAttest, Name: name})
	if err != nil {
		app.DaemonUnreachable(stderr, err)
		return 1
	}
	if resp.Error != "" {
		term.UIErr(stderr, resp.Error, "measured boot needs swtpm on the host, the secure channel, and an image built with this version")
		return 1
	}
	a := resp.Attest
	if a == nil {
		term.UIErr(stderr, "The daemon sent no result")
		return 1
	}
	fmt.Fprintf(stdout, "Measurements of %s in TPM PCR %d\n", name, tpm.PCR)
	rows := make([][2]string, 0, len(a.Events)+1)
	for _, e := range a.Events {
		rows = append(rows, [2]string{e.Name, e.Value})
	}
	if a.Policy != "" {
		rows = append(rows, [2]string{"policy", a.Policy})
	}
	term.UIRows(stdout, rows...)
	if a.Policy != "" {
		term.UINote(stdout, "The policy row is the rule set that the router holds now. It is not part of the quote")
	}
	if !a.Verified {
		term.UIErr(stderr, "Attestation failed: "+a.Problem, "Do not trust this VM. Stop it and look at: scuro logs "+name)
		return 1
	}
	group := a.ChannelKeyExchange
	if group == "" {
		group = "unknown"
	}
	term.UIOK(stdout, "Verified the TPM quote of %s", name)
	term.UIRows(stdout, [2]string{"Quote", "Fresh"}, [2]string{"Signed by", "TPM key of " + name},
		[2]string{"Signature", "ECDSA P-256"}, [2]string{"Measurements", "Match"}, [2]string{"Key exchange", group})

	problems := app.CheckEventOrder(a.Events)
	if quickOnly {
		term.UIWarn(stderr, "The image comparison was skipped. The TPM record was verified, but not that the VM started the installed image")
	} else {
		problems = append(problems, app.ImageProblems(a.Events, vmImage(name), app.SignedImage)...)
		if len(problems) == 0 {
			term.UIOK(stdout, "Verified the root filesystem and kernel against the installed image")
		}
	}
	for _, p := range problems {
		term.UIErr(stderr, p)
	}
	if len(problems) > 0 {
		return 1
	}
	return 0
}

// vmImage asks the daemon which image a VM booted.
func vmImage(name string) string {
	resp, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpList})
	if err != nil {
		return ""
	}
	for _, v := range resp.VMs {
		if v.Name == name {
			return v.Image
		}
	}
	return ""
}
