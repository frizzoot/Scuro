package cli

import (
	"io"
	"slices"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// hostLogin reports whether a policy lets this host reach sshd in the VM.
func hostLogin(p *policy.Policy) bool {
	return slices.ContainsFunc(p.Network.Listen, app.HostSSH)
}

// warnMissingSources warns, before a new VM's first start, about each
// install source of the image that the policy does not reach over HTTPS.
// It only warns: an image that is already installed, or a policy that adds
// its sources later, can be right to leave them out. An unreadable image list
// warns about nothing.
func warnMissingSources(w io.Writer, image string, p *policy.Policy) {
	resp, err := daemon.Call(app.DaemonSocket, helperipc.Request{Op: helperipc.OpImages})
	if err != nil || resp.Error != "" {
		return
	}
	for _, im := range resp.Images {
		if im.Name != image {
			continue
		}
		for _, host := range im.NeedsSources {
			if !app.CoversSource(p, host) {
				term.UIWarn(w, "The policy does not reach %s on port 443. The %s image installs from it on its first start", host, image)
			}
		}
		return
	}
}
