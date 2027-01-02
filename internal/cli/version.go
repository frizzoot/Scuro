package cli

import (
	"encoding/json"
	"io"
	"slices"

	"scuro/internal/arch"
	"scuro/internal/buildinfo"
	"scuro/internal/translation"
)

// imageUserspaceARM is the one capability that depends on the computer.
const imageUserspaceARM = "image.userspace.arm"

// capabilities names the optional features of this Scuro, sorted, for a
// program that must work with several versions, such as Scuro Desktop. Add a
// name in the change that completes the feature, with its checks, and never
// remove or reuse one. The list only tells a program what it can offer: each
// command still checks everything itself.
var capabilities = []string{
	"attest.json",         // scuro attest -json
	"clone.review",        // scuro clone -dry-run, -definition and -base
	"control.json",        // scuro control network and control vms with -json
	"control.vm.network",  // scuro control network with a VM
	"exec.pty",            // scuro exec -tty and -check -tty, with -instance
	"host.limits",         // scuro limits show -json
	"image.build.builder", // scuro build with the isolated builder VM
	"image.build.json",    // scuro build -list -json and -dry-run -json
	"image.key.replace",   // scuro image replace-key
	"image.recipe",        // scuro image recipe, and scuro build -remember
	"image.trust.local",   // scuro image key-status and image trust-local
	imageUserspaceARM,     // scuro build -arch arm64, on an x86-64 computer
	"internet.full",       // a policy may give full access to any public site
	"logs.follow",         // scuro logs -f
	"net.activity",        // scuro net activity
	"policy.allow.read",   // scuro policy apply -allow-read
	"remote.session",      // scuro session -json
	"terminal.screen",     // scuro terminal -json
	"upgrade.portable",    // scuro upgrade -image and -update-packages
	"vault.backup.json",   // scuro vault backup -json and -id
	"watch.json",          // scuro watch -json, and scuro logs with -instance
}

// versionCmd prints the build of this program. The list of features is not
// part of buildinfo.Identity, because other versions of Scuro read that in the
// messages of the daemon and the helper.
func versionCmd(args []string, stdout io.Writer) error {
	if len(args) != 1 || args[0] != "-json" {
		return buildinfo.VersionCommand(stdout, "scuro", args)
	}
	return writeVersionJSON(stdout, buildinfo.Current())
}

// offered are the capabilities of this program on this system. Each of them needs
// a host.
func offered() []string {
	if !onLinux {
		return []string{}
	}
	if translation.Supports(arch.Host(), translation.Arch) {
		return capabilities
	}
	return slices.DeleteFunc(slices.Clone(capabilities), func(name string) bool { return name == imageUserspaceARM })
}

func writeVersionJSON(stdout io.Writer, build buildinfo.Identity) error {
	return json.NewEncoder(stdout).Encode(struct {
		buildinfo.Identity
		Capabilities []string `json:"capabilities"`
	}{build, offered()})
}
