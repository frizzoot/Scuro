package cli

import (
	"fmt"
	"io"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// storageCmd is `scuro storage ls`: the vaults and the disks of imported VMs
// together, as the dashboard's Assets screen shows them. vault ls and disk ls
// show one kind each.
func storageCmd(args []string, stdout, stderr io.Writer) int {
	args, asJSON := jsonFlag(args)
	if len(args) != 1 || args[0] != "ls" {
		fmt.Fprint(stderr, usageOf("storage"))
		return 2
	}
	vaults, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpVaults})
	if err != nil {
		app.DaemonUnreachable(stderr, err)
		return 1
	}
	if vaults.Error != "" {
		term.UIErr(stderr, vaults.Error)
		return 1
	}
	disks, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpDisks})
	if err != nil {
		app.DaemonUnreachable(stderr, err)
		return 1
	}
	if disks.Error != "" {
		term.UIErr(stderr, disks.Error)
		return 1
	}
	if asJSON {
		v, d := vaults.Vaults, disks.Disks
		if v == nil {
			v = []helperipc.VaultInfo{}
		}
		if d == nil {
			d = []helperipc.DiskInfo{}
		}
		return writeJSONObject(stdout, stderr, map[string]any{"vaults": v, "disks": d})
	}
	fmt.Fprintln(stdout, term.Paint(stdout, term.AnsiBold, "Vaults"))
	if writeVaults(stdout, stderr, vaults.Vaults) == 0 {
		fmt.Fprintln(stdout, "None (a policy adds one with resources.vault_mib)")
	}
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, term.Paint(stdout, term.AnsiBold, "Disks of imported VMs"))
	if len(disks.Disks) == 0 {
		fmt.Fprintln(stdout, "None")
	} else {
		writeDisks(stdout, disks.Disks)
	}
	return 0
}
