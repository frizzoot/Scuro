package cli

import (
	"fmt"
	"io"
	"strings"

	"scuro/internal/app"
	"scuro/internal/gpu"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// gpuList is `scuro gpu ls`: every graphics card, whether it is ready for
// the next VM, and why not when it is not.
func gpuList(stdout, stderr io.Writer) int {
	resp, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpGPUs})
	if err != nil {
		app.DaemonUnreachable(stderr, err)
		return 1
	}
	if resp.Error != "" {
		term.UIErr(stderr, resp.Error, opHint(helperipc.Request{Op: helperipc.OpGPUs}, resp.Error))
		return 1
	}
	if len(resp.Cards) == 0 {
		fmt.Fprintln(stderr, "no graphics cards found")
		return 0
	}
	writeCards(stdout, resp.Cards)
	return 0
}

// cardNote says what the operator should know about a card, or "".
func cardNote(c helperipc.GPUCard) string {
	switch c.State {
	case helperipc.CardHeld:
		return "in use by " + app.Dash(c.Holder)
	case helperipc.CardQuarantined:
		if c.HoldReason != "" {
			return "locked after " + app.Dash(c.Holder) + ". " + app.HoldReason(c.HoldReason)
		}
		return "locked, because the setup or cleanup for " + app.Dash(c.Holder) + " did not complete. Read the journal: sudo journalctl -u scuro-helper"
	case helperipc.CardDirty:
		return "will be wiped before the next VM"
	case helperipc.CardHost:
		if len(c.Displays) > 0 {
			return "in use by the host, with a monitor on " + strings.Join(c.Displays, ", ") + ". Take it for VMs with: scuro gpu take"
		}
		return "in use by the host; hand it to VMs with: scuro gpu take"
	case helperipc.CardUnsupported:
		return "not supported. " + gpu.Needs
	case helperipc.CardUnbound:
		if len(c.Problems) == 0 {
			return "no driver uses it. Ready for a VM"
		}
	}
	if len(c.Problems) > 0 {
		return "cannot be passed through: " + c.Problems[0]
	}
	return ""
}

// cardStyle colours the state: green ready, yellow needs a look, red failed.
func cardStyle(c helperipc.GPUCard) string {
	switch {
	case c.State == helperipc.CardQuarantined:
		return term.AnsiRed
	case c.State == helperipc.CardDirty, len(c.Problems) > 0 && (c.State == helperipc.CardFree || c.State == helperipc.CardUnbound):
		return term.AnsiYellow
	case c.State == helperipc.CardFree || c.State == helperipc.CardUnbound:
		return term.AnsiGreen
	}
	if c.State == helperipc.CardUnsupported {
		return term.AnsiDim
	}
	return ""
}

// writeCards prints the cards. Terminal: aligned columns. Piped: one line per
// card, "ADDR id=... group=... driver=... state=... [holder=...]".
func writeCards(w io.Writer, cards []helperipc.GPUCard) {
	if !term.IsTTY(w) {
		for _, c := range cards {
			line := fmt.Sprintf("%s id=%s group=%d driver=%s state=%s", c.Addr, c.ID, c.Group, app.Dash(c.Driver), c.State)
			if c.Holder != "" {
				line += " holder=" + c.Holder
			}
			if c.HoldReason != "" {
				line += " hold_reason=" + term.Clean(c.HoldReason)
			}
			if len(c.Displays) > 0 {
				line += " displays=" + strings.Join(c.Displays, ",")
			}
			if len(c.Problems) > 0 {
				line += " problems=" + fmt.Sprint(len(c.Problems))
			}
			fmt.Fprintln(w, line)
		}
		return
	}
	fmt.Fprintf(w, "%s\n", term.Paint(w, term.AnsiDim, fmt.Sprintf("%-12s  %-9s  %-5s  %-10s  %-11s  %s", "CARD", "ID", "GROUP", "DRIVER", "STATE", "NOTE")))
	for _, c := range cards {
		state := c.State
		if len(c.Problems) > 0 && (c.State == helperipc.CardFree || c.State == helperipc.CardUnbound) {
			state = "blocked"
		}
		group := fmt.Sprint(c.Group)
		if c.Group < 0 {
			group = "-"
		}
		note := cardNote(c)
		if len(c.Others) > 0 {
			note = strings.TrimSpace(note + "  (with " + strings.Join(c.Others, ", ") + ")")
		}
		fmt.Fprintf(w, "%-12s  %-9s  %-5s  %-10s  %s  %s\n", c.Addr, c.ID, group, app.Dash(c.Driver), term.Paint(w, cardStyle(c), fmt.Sprintf("%-11s", state)), term.Clean(note))
	}
}
