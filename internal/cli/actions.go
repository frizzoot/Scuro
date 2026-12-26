package cli

import (
	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// The changes a person can make from the CLI, the dashboard or the MCP
// server, defined once. Each front end takes the daemon request, the
// question and the words from here, so the same action sends the same
// request and reads the same everywhere. Front ends add only what is theirs:
// a key, a flag, a [y/N] prompt or a progress line.

// ChangeRun starts a new VM named name from a policy and an image, with the
// starting user's SSH public keys for images that log in with them.
func ChangeRun(name, policyText, image string, loginKeys []string) app.Change {
	n := term.Clean(name)
	return app.Change{Req: helperipc.Request{Op: helperipc.OpStart, Policy: policyText, Image: image, LoginKeys: loginKeys},
		Busy: "starting " + n, Done: "Started " + n}
}
