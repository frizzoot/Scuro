package cli

import (
	"fmt"
	"io"
	"os"
	"strings"

	"scuro/internal/app"
	"scuro/internal/term"
)

// ResolvePolicy finds a policy operand: a path when it has a slash or ends
// in .json, otherwise a name from the policy directories. A name that no
// directory has, but that is a file here, is read as that file, so a file
// such as compose.yaml gets its own explanation.
func ResolvePolicy(arg string) (string, error) {
	if isPolicyFile(arg) {
		return arg, nil
	}
	path, err := app.FindPolicy(arg, app.PolicyDirs())
	if err != nil {
		if fi, serr := os.Stat(arg); serr == nil && fi.Mode().IsRegular() {
			return arg, nil
		}
		return "", err
	}
	return path, nil
}

func imagesCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "check" {
		return imageFileCmd(checkPublisher, args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "update" {
		return imagesUpdate(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "reconcile" {
		return imagesWork("reconcile", args[1:], os.Stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "recover" {
		return imagesRecover(args[1:], os.Stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "key-status" {
		return imageKeyStatus(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "trust-local" {
		return imageFileCmd(imageTrustLocal, args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "replace-key" {
		return imageReplaceKey(args[1:], os.Stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "recipe" {
		return imageRecipe(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "keygen" {
		return imageFileCmd(imageKeygen, args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "sign" {
		if signsDir(args[1:]) {
			return imageFileCmd(imageSign, args[1:], stdout, stderr)
		}
		return ImagesSign(args[1:], os.Stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "pull" {
		return imagesPull(args[1:], stdout, stderr)
	}
	if len(args) > 0 && (args[0] == "rm" || args[0] == "prune") {
		return imagesManage(args, os.Stdin, stdout, stderr)
	}
	if len(args) == 0 || args[0] != "ls" {
		fmt.Fprint(stderr, imagesUsage)
		return 2
	}
	args, asJSON := jsonFlag(args[1:])
	if len(args) != 0 {
		fmt.Fprint(stderr, imagesUsage)
		return 2
	}
	images, rc := fetchImages(stderr)
	if rc != 0 {
		return rc
	}
	if asJSON {
		return writeJSON(stdout, stderr, "images", images)
	}
	writeImages(stdout, images, app.PolicyDirs())
	if n := staleImages(images); n > 0 {
		term.UINote(stderr, "%d %s built with an older kernel than the newest one on this host", n, term.Plural(n, "image was", "images were"))
	}
	if len(images) == 0 {
		term.UINote(stderr, "No images installed")
	}
	return 0
}

// signsDir reports whether image sign names a built directory (-dir or
// -volume) rather than installed images.
func signsDir(args []string) bool {
	for _, a := range args {
		name, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if strings.HasPrefix(a, "-") && (name == "dir" || name == "volume") {
			return true
		}
	}
	return false
}
