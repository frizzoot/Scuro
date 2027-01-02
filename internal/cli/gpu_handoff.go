package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// gpuTake is `scuro gpu take [-y] [CARD]`. When the card has a monitor attached
// it asks first, because the screen the person is using may go dark. It also asks
// before it stops a desktop that shows on another card. -y answers the question
// for scripts and agents and skips the recovery timer; without it, a card with a
// monitor returns by itself unless `scuro gpu keep` confirms.
func gpuTake(args []string, stdout, stderr io.Writer) int {
	yes, addr := false, ""
	for _, a := range args {
		switch {
		case a == "-y":
			yes = true
		case addr == "" && policy.ValidPCIAddr(a):
			addr = a
		default:
			fmt.Fprint(stderr, "Usage: scuro gpu take [-y] [CARD]\n")
			return 2
		}
	}
	cards, err := app.HostCards()
	if err != nil {
		var r app.Refusal
		if errors.As(err, &r) {
			term.UIErr(stderr, term.ErrText(err), opHint(helperipc.Request{Op: helperipc.OpGPUs}, string(r)))
		} else {
			app.DaemonUnreachable(stderr, err)
		}
		return 1
	}
	card, err := app.ChooseCard(cards, addr)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	if len(card.Displays) > 0 && !yes {
		if !canPrompt(stdout) {
			term.UIErr(stderr, "A monitor is connected to this card ("+strings.Join(card.Displays, ", ")+"), and taking it turns the monitor off",
				"Confirm without a prompt: add -y")
			return 1
		}
		q := fmt.Sprintf("A monitor is connected to %s (%s). Taking it turns the monitor off and stops the desktop. "+
			"Unless you run scuro gpu keep from another terminal within %d seconds, the card returns. Continue?",
			card.Addr, strings.Join(card.Displays, ", "), app.GPUConfirmSeconds)
		if !confirmYes(os.Stdin, stdout, q) {
			term.UINote(stdout, "Nothing was changed")
			return 0
		}
	}
	if len(card.Displays) == 0 && !yes && app.TakeStopsDesktop(cards, card) {
		if !canPrompt(stdout) {
			term.UIErr(stderr, "Taking this card stops the desktop, and every open window closes", "Confirm without a prompt: add -y")
			return 1
		}
		if !confirmYes(os.Stdin, stdout, "Taking "+card.Addr+" stops the desktop, and every open window closes. scuro gpu give starts the desktop again. Continue?") {
			term.UINote(stdout, "Nothing was changed")
			return 0
		}
	}
	return app.GPUHandoff("start", card.Addr, stdout, stderr, len(card.Displays) > 0, yes)
}

// gpuReserve is `sudo scuro gpu reserve [-y] CARD` and `sudo scuro gpu unreserve CARD`.
// A reserved card moves to vfio-pci at every boot, before the desktop starts, so
// VMs can use it without a `take` and the host never drives it. Root runs it,
// because it enables a system service.
func gpuReserve(verb string, args []string, stdout, stderr io.Writer) int {
	yes, addr := false, ""
	for _, a := range args {
		switch {
		case a == "-y" && verb == "enable":
			yes = true
		case addr == "" && policy.ValidPCIAddr(a):
			addr = a
		default:
			fmt.Fprintf(stderr, "Usage: scuro gpu %s CARD\n", map[string]string{"enable": "reserve [-y]", "disable": "unreserve"}[verb])
			return 2
		}
	}
	if addr == "" {
		fmt.Fprintf(stderr, "Usage: scuro gpu %s CARD\n", map[string]string{"enable": "reserve [-y]", "disable": "unreserve"}[verb])
		return 2
	}
	if os.Geteuid() != 0 {
		term.UIErr(stderr, "This changes a system service", "Run it as root: sudo scuro gpu "+map[string]string{"enable": "reserve", "disable": "unreserve"}[verb]+" "+addr)
		return 1
	}
	unit := "scuro-gpu-reserve@" + addr + ".service"
	if verb == "enable" {
		cards, err := app.HostCards()
		if err == nil {
			c, err := app.ChooseCard(cards, addr)
			if errors.Is(err, app.ErrUnsupportedGPU) {
				term.UIErr(stderr, term.ErrText(err))
				return 1
			}
			if err == nil && len(c.Displays) > 0 && !yes {
				if !canPrompt(stdout) {
					term.UIErr(stderr, "A monitor is connected to this card ("+strings.Join(c.Displays, ", ")+"), and the card will no longer drive it",
						"Confirm without a prompt: add -y")
					return 1
				}
				if !confirmYes(os.Stdin, stdout, fmt.Sprintf("Reserving GPU %s assigns it to Scuro VMs. After the next reboot of the host, the desktop cannot use these outputs (%s). Continue?", addr, strings.Join(c.Displays, ", "))) {
					term.UINote(stdout, "Nothing was changed")
					return 0
				}
			}
		}
	}
	if rc := app.RunTool(stdout, stderr, "/usr/bin/systemctl", verb, unit); rc != 0 {
		term.UIErr(stderr, "could not change the reservation (systemctl exited "+strconv.Itoa(rc)+")")
		return rc
	}
	if verb == "enable" {
		term.UIOK(stdout, "Reserved card %s for VMs. The reservation takes effect at the next reboot of the host", addr)
	} else {
		term.UIOK(stdout, "Removed the reservation of card %s. The host uses the card again after its next start", addr)
	}
	return 0
}
