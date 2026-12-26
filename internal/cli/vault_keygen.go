package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"

	"scuro/internal/app"
	"scuro/internal/term"
)

func vaultKeygenCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("vault keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "new directory for the recovery keys")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *dir == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "Usage: scuro vault keygen -dir NEW_DIR")
		return 2
	}
	fingerprint, err := app.WriteVaultKeys(*dir)
	if err != nil {
		term.UIErr(stderr, err.Error())
		return 1
	}
	term.UIOK(stdout, "Made the vault recovery keys")
	term.UIRows(stdout, [2]string{"Private Key", filepath.Join(*dir, "identity.key")},
		[2]string{"Public Key", filepath.Join(*dir, "recipient.pub")}, [2]string{"Fingerprint", fingerprint})
	term.UINote(stdout, "Store the private recovery key separately from the backup")
	return 0
}
