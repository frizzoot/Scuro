package cli

import (
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

var vaultUsage = usageOf("vault")

func vaultCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprint(stdout, vaultUsage)
		return 0
	}
	if len(args) > 0 && (args[0] == "move" || args[0] == "create") {
		return vaultPlace(args[0], args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "keygen" {
		return vaultKeygenCmd(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "backup" {
		return vaultSaveCmd(args[1:], stdout, stderr)
	}
	if len(args) > 0 && (args[0] == "verify" || args[0] == "restore") {
		return vaultBackupCmd(args[0], args[1:], stdout, stderr)
	}
	if len(args) == 3 && args[0] == "image" {
		return vaultImageStep(args[1], args[2], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "upgrade" {
		return vaultUpgradeCmd(args[1:], os.Stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "recover-boot" {
		return vaultRecoverBootCmd(args[1:], stdout, stderr)
	}
	asJSON := false
	if len(args) > 0 && args[0] == "ls" {
		args, asJSON = jsonFlag(args)
	}
	switch {
	case len(args) == 2 && args[0] == "show":
		resp, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpVaultShow, Name: args[1]})
		if err != nil {
			app.DaemonUnreachable(stderr, err)
			return 1
		}
		if resp.Error != "" {
			term.UIErr(stderr, resp.Error)
			return 1
		}
		if len(resp.Vaults) != 1 {
			term.UIErr(stderr, "The installed helper does not report vault details. Update the installation")
			return 1
		}
		app.WriteVaultDetails(stdout, resp.Vaults[0])
		return 0
	case len(args) == 1 && args[0] == "ls":
		resp, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpVaults})
		if err != nil {
			app.DaemonUnreachable(stderr, err)
			return 1
		}
		if resp.Error != "" {
			term.UIErr(stderr, resp.Error)
			return 1
		}
		if asJSON {
			return writeJSON(stdout, stderr, "vaults", resp.Vaults)
		}
		if writeVaults(stdout, stderr, resp.Vaults) == 0 {
			term.UINote(stderr, "No vaults")
		}
		return 0
	case len(args) > 0 && args[0] == "rm":
		rest, yes := takeYes(args[1:])
		fs := flag.NewFlagSet("vault rm", flag.ContinueOnError)
		fs.SetOutput(stderr)
		fs.Usage = func() { fmt.Fprint(stderr, vaultUsage) }
		id := fs.String("id", "", "remove only this vault ID")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		rest = fs.Args()
		// An empty ID would remove the vault without a check.
		if len(rest) != 1 || strings.HasPrefix(rest[0], "-") || (flagGiven(fs, "id") && !validInstance(*id)) {
			fmt.Fprint(stderr, vaultUsage)
			return 2
		}
		args = []string{"rm", rest[0]}
		if !yes {
			saved := false
			if list, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpList, All: true}); err == nil && list.Error == "" {
				_, saved = app.VMOfName(list.VMs, args[1])
			}
			if ok, code := confirmChange(os.Stdin, stdout, stderr, false, "the vault of "+args[1]+" and its key", app.ChangeRemoveVault(args[1], saved).Question); !ok {
				return code
			}
		}
		req := app.ChangeRemoveVault(args[1], false).Req
		req.ExpectedVaultID = *id
		resp, err := app.DaemonCall(req)
		if err != nil {
			app.DaemonUnreachable(stderr, err)
			return 1
		}
		if resp.Error != "" {
			term.UIErr(stderr, resp.Error, "List vaults: scuro vault ls")
			return 1
		}
		term.UIOK(stdout, "Removed the vault of %s", args[1])
		term.UINote(stdout, "The vault disk and its key were removed")
		return 0
	}
	fmt.Fprint(stderr, vaultUsage)
	return 2
}

// writeVaults prints the vaults as a table, then a warning for each record
// that cannot be read: in the table a long message would push the other
// columns out of a narrow window. The helper tells a user about unreadable
// records it may not name in one entry without a name, which is a warning
// only. It reports how many vaults the table lists.
func writeVaults(w, stderr io.Writer, vs []helperipc.VaultInfo) int {
	t := term.NewTable("NAME", "SIZE", "PROTECTION", "OWNER", "IN USE")
	var warnings []string
	n := 0
	for _, v := range vs {
		if v.Error != "" {
			if v.Name == "" {
				warnings = append(warnings, v.Error)
				continue
			}
			t.Add(v.Name, "?", "Needs attention", "?", "?")
			warnings = append(warnings, "Vault "+v.Name+": "+v.Error)
			n++
			continue
		}
		n++
		prot := "Encrypted"
		style := ""
		if v.Mode == helperipc.VaultPlain {
			prot, style = "Not encrypted", term.AnsiYellow
		}
		owner := app.VaultOwner(v.OwnerUID)
		use := "No"
		if v.InUse {
			use = "Yes"
		}
		t.AddStyled([]string{v.Name, fmt.Sprintf("%d MiB", v.MiB), prot, owner, use}, []string{"", "", style})
	}
	t.Print(w)
	for _, msg := range warnings {
		term.UIWarn(stderr, "%s", msg)
	}
	return n
}

// storageOwnerRefusal is how the helper refuses a directory above vault
// storage that does not belong to root or that others may write.
var storageOwnerRefusal = regexp.MustCompile(`^(?:helper: )?vault: (/.*?) (?:is writable by group or others|does not belong to root)\. `)

// storageOwnerHint is the command that makes such a directory acceptable ("" for
// any other error). The path is the helper's, checked as a clean absolute
// path, and quoted for the shell.
func storageOwnerHint(msg string) string {
	m := storageOwnerRefusal.FindStringSubmatch(msg)
	if m == nil {
		return ""
	}
	dir := term.ShellWord(m[1])
	return "Run sudo chown root:root " + dir + " && sudo chmod go-w " + dir + ", then try again"
}

func vaultPlace(action string, args []string, out, stderr io.Writer) int {
	fs := flag.NewFlagSet("vault "+action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	q := helperipc.VaultPlacement{Create: action == "create"}
	fs.StringVar(&q.Mount, "mount", "", "expected mount point (defaults to the storage directory)")
	fs.BoolVar(&q.DryRun, "dry-run", false, "check destination and available space")
	if q.Create {
		owner, _ := strconv.Atoi(os.Getenv("SUDO_UID"))
		fs.IntVar(&q.Owner, "owner", owner, "numeric vault owner (default invoking user)")
		fs.IntVar(&q.MiB, "size", 0, "vault size in MiB")
	}
	if fs.Parse(args) != nil || fs.NArg() != 2 || q.Create && q.MiB < 16 {
		fmt.Fprint(stderr, usageOf("vault "+action))
		return 2
	}
	if os.Geteuid() != 0 {
		term.UIErr(stderr, "Run sudo scuro vault "+action+" to select a host storage directory")
		return 1
	}
	q.Name, q.Parent = fs.Arg(0), fs.Arg(1)
	if !q.DryRun && !q.Create {
		term.UINote(out, "Copying and verifying the disk and TPM state. Check vault show if interrupted")
	}
	resp, err := helperipc.Call(helperipc.DefaultSocket, helperipc.Request{Op: helperipc.OpVaultPlace, Placement: &q}, 24*time.Hour)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err), "Check the installed helper and scuro vault show "+q.Name+" before retrying")
		return 1
	}
	if resp.Error != "" {
		term.UIErr(stderr, resp.Error, storageOwnerHint(resp.Error))
		return 1
	}
	if q.DryRun {
		term.UINote(out, "Preview: %s", term.Clean(resp.Log))
	} else {
		term.UIOK(out, "Vault %s", term.Clean(resp.Log))
	}
	return 0
}
