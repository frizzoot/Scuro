package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/imagetransfer"
	"scuro/internal/term"
	"scuro/internal/vaultbackup"
)

// vaultSaveCmd handles `scuro vault backup`.
func vaultSaveCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("vault backup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, vaultUsage) }
	var b app.VaultBackup
	fs.StringVar(&b.RecipientFile, "recipient-file", "", "public recovery key file")
	fs.StringVar(&b.File, "o", "", "new backup file")
	fs.StringVar(&b.VaultID, "id", "", "back up only this vault ID")
	withImage := fs.Bool("with-image", false, "also save the image build that the vault needs, as FILE.image")
	asJSON := fs.Bool("json", false, "write the finished backup as JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 || b.File == "" || b.RecipientFile == "" || (flagGiven(fs, "id") && !validInstance(b.VaultID)) {
		fmt.Fprint(stderr, vaultUsage)
		return 2
	}
	b.Name = fs.Arg(0)
	imageFile := b.File + ".image"
	if *withImage {
		// Known before the long copy, not after it.
		if _, err := os.Lstat(imageFile); !errors.Is(err, os.ErrNotExist) {
			term.UIErr(stderr, "The image file "+imageFile+" already exists or cannot be checked. Choose a new path")
			return 1
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	saved, err := app.BackupVaultFile(ctx, b)
	if err != nil {
		term.UIErr(stderr, err.Error())
		if ctx.Err() != nil {
			return 130
		}
		return 1
	}
	var imageErr error
	if *withImage {
		imageErr = saveVaultImage(ctx, b.Name, saved.Boot, imageFile)
	}
	if *asJSON {
		out := map[string]any{"action": "backup", "name": b.Name, "vault_id": saved.VaultID, "mib": saved.MiB,
			"file": b.File, "recipient_fingerprint": saved.Fingerprint, "boot": saved.Boot}
		switch {
		case imageErr != nil:
			out["outcome"], out["completed"], out["failed_step"] = "partial", []string{"vault"}, "image"
		case *withImage:
			out["image_file"] = imageFile
		}
		if rc := writeJSONObject(stdout, stderr, out); rc != 0 {
			return rc
		}
	} else {
		term.UIOK(stdout, "Saved the backup to %s", b.File)
		term.UINote(stdout, "Public recovery key fingerprint %s", saved.Fingerprint)
	}
	if imageErr != nil {
		term.UIErr(stderr, "The vault backup is complete, but its image build was not saved: "+imageErr.Error(),
			"The backup opens only with that image build. Solve this problem, then make a new backup")
		return 1
	}
	if *asJSON {
		return 0
	}
	if *withImage {
		term.UINote(stdout, "Saved the image build to %s. The file is not secret. It has no volumes", imageFile)
	} else {
		term.UINote(stdout, "The backup does not include boot images and volumes")
	}
	term.UINote(stdout, "Keep the private recovery key separate from the backup")
	return 0
}

// vaultBackupCmd handles `scuro vault verify` and `scuro vault restore`.
func vaultBackupCmd(op string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("vault "+op, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var identity, image string
	fs.Usage = func() { fmt.Fprint(stderr, vaultUsage) }
	fs.StringVar(&identity, "identity", "", "private recovery key file")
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
	var err error
	switch op {
	case "verify":
		if fs.NArg() != 1 || identity == "" {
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
		if fs.NArg() != 2 || identity == "" || (asJSON && image != "") {
			fmt.Fprint(stderr, vaultUsage)
			return 2
		}
		var v helperipc.VaultInfo
		v, err = app.RestoreVaultFileInfo(fs.Arg(0), fs.Arg(1), identity)
		if err == nil && asJSON {
			if v.ID == "" || v.Name != fs.Arg(0) {
				term.UIErr(stderr, "Cannot confirm which vault was restored. Check it with scuro vault ls before you remove anything")
				return 1
			}
			return writeJSONObject(stdout, stderr, map[string]any{"vault": v})
		}
	}
	if err != nil {
		term.UIErr(stderr, err.Error())
		return 1
	}
	if op == "restore" {
		term.UIOK(stdout, "Restored the vault %s", fs.Arg(0))
		term.UINote(stdout, "No VM was started")
		if image != "" {
			return vaultImageStep(fs.Arg(0), image, stdout, stderr)
		}
	}
	term.UINote(stdout, "Not checked: if the vault opens. It opens only with the image and kernel it was last used with")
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
		return nil, errors.New("Scuro has no record of the image build that this vault needs")
	}
	return resp.Vaults[0].Boot, nil
}

// saveImageBuild is a variable for tests, which have no installed images.
var saveImageBuild = imagetransfer.SaveVaultImage

// saveVaultImage saves the image build of boot, the one in the backup of name.
func saveVaultImage(ctx context.Context, name string, boot *vaultbackup.Boot, out string) error {
	if boot == nil {
		return errors.New("Scuro has no record of the image build that this vault needs")
	}
	defer app.UIBusy("Saving the image build of %s", name).Stop()
	return saveImageBuild(ctx, boot.Image, boot.ManifestDigest, out)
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
		term.UIOK(stdout, "The image %s is already the build that this vault needs", boot.Image)
	case imagetransfer.VaultImageInstalled:
		term.UIOK(stdout, "Installed the image %s, the build that this vault needs", boot.Image)
	default:
		term.UIOK(stdout, "Kept the sealed build of %s next to the installed build", boot.Image)
		term.UINote(stdout, "This host has a different build of the image. Before the next start, move the vault to that build: "+vaultUpgradeCommand(name))
	}
	return 0
}

// vaultUpgradeCommand is the command that moves the vault name to the current
// kernel and image. Only a vault without a saved VM needs the policy for it.
func vaultUpgradeCommand(name string) string {
	if vms, err := savedVMs(); err == nil {
		if _, ok := vms[name]; ok {
			return "scuro vault upgrade " + name
		}
	}
	return "scuro vault upgrade -policy FILE " + name
}
