package cli

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

var vaultUpgradeUsage = usageOf("vault upgrade")

// vaultUpgradeProgress says what the two short boots of a vault upgrade do.
var vaultUpgradeProgress = [2]string{
	"Checking the new versions of %s. The VM starts briefly without its workload",
	"Changing the vault of %s to open with them. The VM starts briefly again",
}

// vaultUpgradeCmd plans the upgrade (one short boot of the new image that
// only reports its measurements), shows what changes, asks, and applies it
// (one short boot of the original image that moves the key).
func vaultUpgradeCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("vault upgrade", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, vaultUpgradeUsage) }
	policyFile := fs.String("policy", "", "")
	yes := fs.Bool("y", false, "")
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprint(stdout, vaultUpgradeUsage)
		return 0
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprint(stderr, vaultUpgradeUsage)
		return 2
	}
	name := fs.Arg(0)
	req := helperipc.Request{Op: helperipc.OpVaultUpgrade, Name: name, VaultUpgrade: helperipc.VaultUpgradePlan}
	if *policyFile != "" {
		text, err := os.ReadFile(*policyFile)
		if err == nil {
			// A copy with this hostname, as for scuro policy apply.
			text, _, err = app.PolicyForVM(text, name)
		}
		if err != nil {
			term.UIErr(stderr, term.ErrText(err))
			return 1
		}
		req.Policy = string(text)
	}
	step := func() (helperipc.VaultInfo, bool) {
		resp, err := app.DaemonCall(req)
		if err != nil {
			app.DaemonUnreachable(stderr, err)
			return helperipc.VaultInfo{}, false
		}
		if resp.Error != "" {
			term.UIErr(stderr, resp.Error, opHint(req, resp.Error))
			return helperipc.VaultInfo{}, false
		}
		if len(resp.Vaults) != 1 {
			term.UIErr(stderr, "the daemon did not report the vault")
			return helperipc.VaultInfo{}, false
		}
		return resp.Vaults[0], true
	}
	uiProgress(stdout, vaultUpgradeProgress[0], name)
	v, ok := step()
	if !ok {
		return 1
	}
	changes := term.Clean(strings.Join(v.UpgradeChanges, ", "))
	fmt.Fprintf(stdout, "The vault of %s opens only with the kernel, image and settings that it was set up with. Changed since then: %s\n", term.Clean(name), changes)
	fmt.Fprintf(stdout, "The upgrade starts the previous image once, without its workload or network. The data in the vault stays the same.\n")
	if !*yes && !confirmYes(stdin, stdout, "Upgrade the vault of "+term.Clean(name)+" to open with the new ones?") {
		term.UINote(stdout, "The vault was not upgraded")
		return 1
	}
	req.VaultUpgrade = helperipc.VaultUpgradeApply
	req.UpgradeID = v.UpgradeID
	uiProgress(stdout, vaultUpgradeProgress[1], name)
	if _, ok := step(); !ok {
		return 1
	}
	term.UIOK(stdout, "Upgraded the vault of %s", name)
	term.UIRows(stdout, [2]string{"Changes", changes})
	term.UINote(stdout, "The next start uses the new versions. If it fails, try the previous ones: scuro start -recover "+term.Clean(name))
	return 0
}

func vaultRecoverBootCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("vault recover-boot", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	policyFile := fs.String("policy", "", "Original policy file")
	image := fs.String("image", "", "Original image name")
	kernel := fs.String("kernel-sha256", "", "SHA-256 of the kernel that the vault was made with, from the kernel store")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		fmt.Fprint(stderr, usageOf("vault recover-boot"))
		return 2
	}
	req := helperipc.Request{Op: helperipc.OpVaultUpgrade, Name: fs.Arg(0), VaultUpgrade: helperipc.VaultRecoverBoot, Image: *image, RecoveryKernelSHA: *kernel}
	if *policyFile != "" {
		text, err := os.ReadFile(*policyFile)
		if err != nil {
			term.UIErr(stderr, term.ErrText(err))
			return 1
		}
		req.Policy = string(text)
	}
	uiProgress(stdout, "Testing if the original image and kernel open the vault of %s", term.Clean(req.Name))
	resp, err := app.DaemonCall(req)
	if err != nil {
		app.DaemonUnreachable(stderr, err)
		return 1
	}
	if resp.Error != "" {
		term.UIErr(stderr, resp.Error)
		return 1
	}
	if len(resp.Vaults) != 1 || resp.Vaults[0].Boot == nil {
		term.UIErr(stderr, "The daemon did not report a recovered boot")
		return 1
	}
	term.UIOK(stdout, "Recovered the vault boot record for %s", term.Clean(req.Name))
	return 0
}
