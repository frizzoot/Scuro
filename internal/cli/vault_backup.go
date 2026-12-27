package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/imagetransfer"
	"scuro/internal/term"
	"scuro/internal/vaultbackup"
)

func vaultBackupCmd(op string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("vault "+op, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var recipient, identity, output, image string
	var withImage bool
	fs.Usage = func() { fmt.Fprint(stderr, vaultUsage) }
	if op == "backup" {
		fs.StringVar(&recipient, "recipient-file", "", "public recovery key file")
		fs.StringVar(&output, "o", "", "new backup file")
		fs.BoolVar(&withImage, "with-image", false, "also save the image build the vault is sealed to, as FILE.image")
	} else {
		fs.StringVar(&identity, "identity", "", "private recovery key file")
	}
	var asJSON bool
	if op == "restore" {
		fs.BoolVar(&asJSON, "json", false, "write the restored vault identity as JSON")
		fs.StringVar(&image, "image", "", "image file saved with the backup; put that build back too")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	var fingerprint string
	var err error
	switch op {
	case "backup":
		if fs.NArg() != 1 || output == "" || identity != "" || recipient == "" {
			fmt.Fprint(stderr, vaultUsage)
			return 2
		}
		fingerprint, err = app.BackupVaultFile(fs.Arg(0), recipient, output)
	case "verify":
		if fs.NArg() != 1 || identity == "" || recipient != "" || output != "" {
			fmt.Fprint(stderr, vaultUsage)
			return 2
		}
		var m vaultbackup.Manifest
		m, err = app.VerifyVaultFile(fs.Arg(0), identity)
		if err == nil {
			term.UIOK(stdout, "Verified the backup of %s", m.Name)
			term.UINote(stdout, "Public recovery key fingerprint %s", m.RecipientFingerprint)
			writeNoteRows(stdout, app.BootRows(m.Boot, 0))
		}
	case "restore":
		if fs.NArg() != 2 || identity == "" || recipient != "" || output != "" || (asJSON && image != "") {
			fmt.Fprint(stderr, vaultUsage)
			return 2
		}
		var v helperipc.VaultInfo
		v, err = app.RestoreVaultFileInfo(fs.Arg(0), fs.Arg(1), identity)
		if err == nil && asJSON {
			if v.ID == "" || v.Name != fs.Arg(0) {
				term.UIErr(stderr, "Restored vault identity is uncertain. Inspect scuro vault ls before cleanup")
				return 1
			}
			return writeJSONObject(stdout, stderr, map[string]any{"vault": v})
		}
	}
	if err != nil {
		term.UIErr(stderr, err.Error())
		return 1
	}
	switch op {
	case "backup":
		term.UIOK(stdout, "Saved the backup to %s", output)
		term.UINote(stdout, "Public recovery key fingerprint %s", fingerprint)
		if withImage {
			if err := saveVaultImage(fs.Arg(0), output+".image"); err != nil {
				term.UIErr(stderr, "the vault backup is complete, but its image build was not saved: "+err.Error())
				return 1
			}
			term.UINote(stdout, "Saved the image build to %s. The file is not secret. It has no volumes", output+".image")
		} else {
			term.UINote(stdout, "The backup does not include boot images and volumes")
		}
		term.UINote(stdout, "Keep the private recovery key separate from the backup")
		return 0
	case "restore":
		term.UIOK(stdout, "Restored the vault %s", fs.Arg(0))
		term.UINote(stdout, "No VM was started")
		if image != "" {
			return vaultImageStep(fs.Arg(0), image, stdout, stderr)
		}
	}
	term.UINote(stdout, "Unlocking was not checked. The original boot software is necessary")
	return 0
}

// vaultBoot asks which image build the vault of name is sealed to.
func vaultBoot(name string) (*vaultbackup.Boot, error) {
	resp, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpVaultShow, Name: name})
	if err != nil {
		return nil, err
	}
	if resp.Error != "" {
		return nil, errors.New(resp.Error)
	}
	if len(resp.Vaults) != 1 || resp.Vaults[0].Boot == nil {
		return nil, errors.New("the boot this vault is sealed to was not recorded")
	}
	return resp.Vaults[0].Boot, nil
}

func saveVaultImage(name, out string) error {
	boot, err := vaultBoot(name)
	if err != nil {
		return err
	}
	defer app.UIBusy("Saving the image build of %s", name).Stop()
	return imagetransfer.SaveVaultImage(boot.Image, boot.ManifestDigest, out)
}

// vaultImageStep puts the image build a vault is sealed to back on this
// host from a file saved by `vault backup -with-image`.
func vaultImageStep(name, bundle string, stdout, stderr io.Writer) int {
	boot, err := vaultBoot(name)
	if err != nil {
		term.UIErr(stderr, err.Error())
		return 1
	}
	uiProgress(stdout, "Restoring the image build of %s. Sudo can ask for a password", name)
	how, err := imagetransfer.RestoreVaultImage(context.Background(), boot.Image, boot.ManifestDigest, bundle)
	if err != nil {
		term.UIErr(stderr, err.Error())
		return 1
	}
	switch how {
	case imagetransfer.VaultImagePresent:
		term.UIOK(stdout, "The image %s is already the build that this vault is sealed to", boot.Image)
	case imagetransfer.VaultImageInstalled:
		term.UIOK(stdout, "Installed the image %s as the build that this vault is sealed to", boot.Image)
	default:
		term.UIOK(stdout, "Kept the sealed build of %s next to the installed build", boot.Image)
		term.UINote(stdout, "The installed build is a different one. Move the vault to it before the first start: scuro vault upgrade -policy FILE "+name)
	}
	return 0
}
