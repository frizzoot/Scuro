package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
	"scuro/internal/imagetransfer"
	"scuro/internal/term"
)

var imagesUsage = usageOf("image")

// imagesPull handles `scuro image pull`: a signed image copied from another
// host, checked against the local signing trust, then published by the root
// helper. It never copies keys and never starts a VM.
func imagesPull(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprint(stdout, imagesUsage)
		return 0
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := imagetransfer.Run(ctx, args); err != nil {
		if strings.HasPrefix(err.Error(), "usage:") {
			fmt.Fprint(stderr, imagesUsage)
			return 2
		}
		term.UIErr(stderr, err.Error())
		return 1
	}
	return 0
}

// imagesManage handles `scuro image rm` and `scuro image prune`.
func imagesManage(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	sub, args := args[0], args[1:]
	yes, bound, dryRun, asJSON := false, false, false, false
	manifest := ""
	var names []string
	reasons := map[string]string{} // why prune removes an image
	for i := 0; i < len(args); i++ {
		a := args[i]
		flagName, value, inline := strings.Cut(a, "=")
		switch {
		case a == "-y" || a == "-yes":
			yes = true
		case sub == "prune" && (a == "-dry-run" || a == "--dry-run"):
			dryRun = true
		case sub == "prune" && (a == "-json" || a == "--json"):
			asJSON = true
		case sub == "rm" && !bound && flagName == "-manifest":
			if !inline && i+1 < len(args) {
				i++
				value = args[i]
			}
			bound, manifest = true, value
		case strings.HasPrefix(a, "-"):
			fmt.Fprint(stderr, imagesUsage)
			return 2
		default:
			names = append(names, a)
		}
	}
	// An empty or malformed digest is refused: it must never mean any build.
	if bound && (len(names) != 1 || !validManifestDigest(manifest)) || dryRun && yes || asJSON && !dryRun {
		fmt.Fprint(stderr, imagesUsage)
		return 2
	}
	switch {
	case sub == "rm" && len(names) > 0:
	case sub == "prune" && len(names) == 0:
		list, code := fetchImages(stderr)
		if code != 0 {
			return code
		}
		names = app.PruneCandidates(list)
		reasons = imageProblems(list)
		if asJSON && (len(names) == 0 || len(names) < len(list)) {
			return writePruneJSON(stdout, stderr, list, reasons)
		}
		if len(names) == 0 && dryRun {
			term.UIOK(stdout, "Every image can start. There is nothing to remove")
			return 0
		}
		if len(names) == 0 {
			term.UIOK(stdout, "Every image can start. Nothing was removed")
			return 0
		}
		if len(names) == len(list) {
			term.UIErr(stderr, "no installed image can start. The cause is probably a problem with the signing keys, and not the age of the images",
				"check /etc/scuro/image-keys, or remove a single image with: scuro image rm NAME")
			return 1
		}
		if dryRun {
			fmt.Fprint(stdout, imageRemovalText(names, reasons))
			return 0
		}
	default:
		fmt.Fprint(stderr, imagesUsage)
		return 2
	}
	if !yes && !canPrompt(stdout) {
		term.UIErr(stderr, "This permanently removes images. Run it in a terminal to confirm, or add -y")
		return 2
	}
	if bound && !imageHasManifest(names[0], manifest, stderr) {
		return 1
	}
	if !yes {
		fmt.Fprint(stdout, imageRemovalText(names, reasons))
		if !confirmYes(stdin, stdout, "Remove them permanently?") {
			term.UINote(stdout, "Nothing was removed")
			return 0
		}
	}
	failed := 0
	for i, n := range names {
		req := app.ChangeRemoveImage(n).Req
		req.ExpectedManifest = manifest
		resp, err := daemonStep(i+1, len(names), req)
		if err != nil {
			app.DaemonUnreachable(stderr, err)
			return 1
		}
		if resp.Error != "" {
			term.UIErr(stderr, resp.Error)
			failed++
			continue
		}
		term.UIOK(stdout, "Removed the image %s", n)
		if resp.ImageKept {
			term.UINote(stdout, "A private copy stays on the host, because an encrypted vault needs this build")
		}
	}
	if failed > 0 {
		return 1
	}
	return 0
}

// writePruneJSON lists the images that a prune removes. A program can remove
// each one with scuro image rm -manifest, which refuses another build.
func writePruneJSON(stdout, stderr io.Writer, list []helperipc.ImageInfo, reasons map[string]string) int {
	type prunable struct {
		Name     string `json:"name"`
		Manifest string `json:"manifest"` // "" when it cannot be read
		Reason   string `json:"reason"`
	}
	var out []prunable
	for _, im := range list {
		if im.Error != "" {
			out = append(out, prunable{im.Name, im.Manifest, reasons[im.Name]})
		}
	}
	return writeJSON(stdout, stderr, "images", out)
}

// imageProblems says for each image why it cannot start, "" when it can.
func imageProblems(list []helperipc.ImageInfo) map[string]string {
	out := map[string]string{}
	for _, im := range list {
		out[im.Name] = term.UpperFirst(term.Clean(im.Error))
	}
	return out
}

// imageRemovalText lists the images that a removal deletes, each with the
// reason it is on the list when there is one.
func imageRemovalText(names []string, reasons map[string]string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Remove %d %s:\n", len(names), term.Plural(len(names), "image", "images"))
	for _, n := range names {
		if r := reasons[n]; r != "" {
			fmt.Fprintf(&b, "  %s: %s\n", n, r)
		} else {
			fmt.Fprintf(&b, "  %s\n", n)
		}
	}
	return b.String()
}

func validManifestDigest(s string) bool {
	hash, ok := strings.CutPrefix(s, "sha256:")
	return ok && validReviewBase(hash)
}

// imageHasManifest checks, before a removal bound to a manifest digest, that
// the installed image is that build, and reports why not. The helper checks
// it again as it deletes. This look first is for a daemon or helper that knows
// no digests, still running during an upgrade: it would ignore the digest and
// delete, but it also lists none, so nothing is sent to it.
func imageHasManifest(name, digest string, stderr io.Writer) bool {
	images, code := fetchImages(stderr)
	if code != 0 {
		return false
	}
	const list = "List images: scuro image ls"
	for _, im := range images {
		switch {
		case im.Name != name:
			continue
		case im.Manifest == "":
			term.UIErr(stderr, "The image "+name+" has no readable manifest to check. Nothing was removed", "To remove it by name, run scuro image rm "+name)
		case im.Manifest != digest:
			term.UIErr(stderr, "The image "+name+" is not the build with this manifest. Nothing was removed", list)
		default:
			return true
		}
		return false
	}
	term.UIErr(stderr, "No image is named "+term.Clean(name), list)
	return false
}

func fetchImages(stderr io.Writer) ([]helperipc.ImageInfo, int) {
	resp, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpImages})
	if err != nil {
		app.DaemonUnreachable(stderr, err)
		return nil, 1
	}
	if resp.Error != "" {
		term.UIErr(stderr, resp.Error)
		return nil, 1
	}
	return resp.Images, 0
}

var imagesSignUsage = usageOf("image sign")

// ImagesSign handles `scuro image sign`. The CLI signs as the user, who holds
// the private key; the helper checks the signature against its trusted keys
// and installs the manifest. The helper never sees the key.
func ImagesSign(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("image sign", flag.ContinueOnError)
	fs.Usage = flagUsage(fs, stderr)
	fs.SetOutput(stderr)
	keyPath := fs.String("key", filepath.Join(app.DefaultKeyDir(), keyFile), "private key file")
	all := fs.Bool("all", false, "sign every image whose release is none")
	preserve := fs.Bool("preserve-manifest", false, "sign the present manifest again without a change")
	yes := fs.Bool("y", false, "do not ask for confirmation")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	names := fs.Args()
	if (*all && (len(names) > 0 || *preserve)) || (!*all && len(names) == 0) {
		fmt.Fprint(stderr, imagesSignUsage)
		return 2
	}
	if *all {
		list, code := fetchImages(stderr)
		if code != 0 {
			return code
		}
		for _, im := range list {
			if im.Error == "" && im.Release == 0 {
				names = append(names, im.Name)
			}
		}
		if len(names) == 0 {
			term.UIOK(stdout, "every usable image already has a release number")
			return 0
		}
	}
	for _, n := range names {
		if !helperipc.ValidImageName(n) {
			term.UIErr(stderr, fmt.Sprintf("%q is not a valid image name", n))
			return 2
		}
	}
	priv, err := loadSigningKey(*keyPath)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	defer priv.Destroy()
	keyID := priv.Public().ID
	if !*yes {
		if !canPrompt(stdout) {
			term.UIErr(stderr, "Signing certifies that these images were built here. Run it in a terminal to confirm, or add -y")
			return 2
		}
		fmt.Fprintf(stdout, "Sign %d image(s) with the local key %s: %s\n", len(names), keyID, strings.Join(names, ", "))
		if !confirmYes(stdin, stdout, "Only sign images you built yourself. Continue?") {
			term.UINote(stdout, "Nothing was signed")
			return 0
		}
	}
	failed := 0
	for i, n := range names {
		dir := filepath.Join(app.DefaultImagesDir, n)
		// One activity line for both halves: signing here, installing there.
		busy := app.UIBusy("Signing %s", n)
		if len(names) > 1 {
			busy = uiStep(i+1, len(names), "Signing %s", n)
		}
		var out, sig []byte
		var m app.Manifest
		var err error
		if *preserve {
			out, m, err = manifestForRefresh(dir)
			if err == nil {
				sig = imagesig.Sign(priv, n, out)
			}
		} else {
			out, sig, m, err = signManifest(priv, n, dir, 0, app.DefaultImagesDir, defaultMinReleaseDir)
		}
		if err != nil {
			busy.Stop()
			term.UIErr(stderr, fmt.Sprintf("%s: %v", n, err), "List installed images: scuro image ls")
			failed++
			continue
		}
		resp, err := daemon.Call(app.DaemonSocket, helperipc.Request{Op: helperipc.OpImageSign, Name: n, Manifest: out, Signature: sig, PreserveManifest: *preserve})
		busy.Stop()
		if err != nil {
			app.DaemonUnreachable(stderr, err)
			return 1
		}
		if resp.Error != "" {
			term.UIErr(stderr, resp.Error)
			failed++
			continue
		}
		term.UIOK(stdout, "Signed %s", n)
		term.UIRows(stdout, [2]string{"Release", fmt.Sprint(m.Release)}, [2]string{"Key", keyID})
	}
	if failed > 0 {
		return 1
	}
	return 0
}

func imagesUpdate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("image update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dry := fs.Bool("dry-run", false, "verify and preview only")
	yes := fs.Bool("y", false, "approve publication")
	if fs.Parse(args) != nil || fs.NArg() != 2 || *dry && *yes {
		fmt.Fprint(stderr, usageOf("image update"))
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := imagetransfer.Update(ctx, fs.Args(), *dry, func() bool {
		return *yes || canPrompt(stdout) && confirmYes(os.Stdin, stdout, "Install this signed release and refuse older ones from now on?")
	}); err != nil {
		term.UIErr(stderr, err.Error())
		return 1
	}
	return 0
}
