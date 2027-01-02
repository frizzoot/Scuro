package app

import (
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strconv"
	"strings"

	"scuro/internal/gpu"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

const (
	gpuRevertTmr = "scuro-gpu-revert.timer"
	// GPUConfirmSeconds is how long a person has to run `scuro gpu keep` after
	// taking a card that has a monitor. It must equal CONFIRM_SECS in
	// packaging/gpu-host.sh, which starts the timer.
	GPUConfirmSeconds = 60
)

// Refusal is an error message the daemon sent, as opposed to a daemon that
// could not be reached.
type Refusal string

func (r Refusal) Error() string { return string(r) }

// ErrUnsupportedGPU is in the error for a card that VMs cannot use.
var ErrUnsupportedGPU = errors.New("unsupported GPU")

type unsupportedGPU struct{ error }

func (unsupportedGPU) Is(target error) bool { return target == ErrUnsupportedGPU }

// HostCards lists the cards the host still drives. ChooseCard picks one that
// VMs can be given and refuses the unsupported ones.
func HostCards() ([]helperipc.GPUCard, error) {
	resp, err := DaemonCall(helperipc.Request{Op: helperipc.OpGPUs})
	if err != nil {
		return nil, err
	}
	if resp.Error != "" {
		return nil, Refusal(resp.Error)
	}
	var out []helperipc.GPUCard
	for _, c := range resp.Cards {
		switch c.State {
		case helperipc.CardHost, helperipc.CardUnbound, helperipc.CardUnsupported:
			out = append(out, c)
		}
	}
	return out, nil
}

// ChooseCard picks the card to take: the one named, or the only candidate.
func ChooseCard(cards []helperipc.GPUCard, addr string) (helperipc.GPUCard, error) {
	if addr != "" {
		for _, c := range cards {
			if c.Addr != addr {
				continue
			}
			if c.State == helperipc.CardUnsupported {
				vendor, _, _ := strings.Cut(c.ID, ":")
				return helperipc.GPUCard{}, unsupportedGPU{gpu.UnsupportedError(addr, "0x"+vendor)}
			}
			return c, nil
		}
		return helperipc.GPUCard{}, fmt.Errorf("%s is not a card the host is using. See: scuro gpu ls", addr)
	}
	all := cards
	cards = slices.DeleteFunc(slices.Clone(all), func(c helperipc.GPUCard) bool { return c.State == helperipc.CardUnsupported })
	switch len(cards) {
	case 0:
		if len(all) > 0 {
			return helperipc.GPUCard{}, unsupportedGPU{errors.New("the host has no supported GPU to hand over. " + gpu.Needs)}
		}
		return helperipc.GPUCard{}, errors.New("no card is in use by the host. See: scuro gpu ls")
	case 1:
		return cards[0], nil
	}
	names := make([]string, len(cards))
	for i, c := range cards {
		names[i] = c.Addr
	}
	return helperipc.GPUCard{}, fmt.Errorf("the host is using %d cards (%s). Name the one to take, for example: scuro gpu take %s",
		len(cards), strings.Join(names, ", "), cards[0].Addr)
}

// desktopRunning reports whether a desktop session or login screen runs.
var desktopRunning = func() bool {
	return exec.Command("/usr/bin/systemctl", "is-active", "--quiet", "display-manager").Run() == nil
}

// TakeStopsDesktop reports whether handing over card stops the desktop.
// packaging/gpu-host.sh stops it unless another card shares the driver and the
// card has no monitor. The desktop can also run on another card, such as the
// processor's own graphics.
func TakeStopsDesktop(cards []helperipc.GPUCard, card helperipc.GPUCard) bool {
	shared := card.Driver != "" && slices.ContainsFunc(cards, func(c helperipc.GPUCard) bool {
		return c.Addr != card.Addr && c.Driver == card.Driver
	})
	return (len(card.Displays) > 0 || !shared) && desktopRunning()
}

// GPUKeep is `scuro gpu keep`: it confirms a take that has a recovery timer.
func GPUKeep(stdout, stderr io.Writer) int {
	if exec.Command("/usr/bin/systemctl", "is-active", "--quiet", gpuRevertTmr).Run() != nil {
		term.UIOK(stdout, "Nothing is waiting for confirmation")
		return 0
	}
	if rc := RunTool(stdout, stderr, "/usr/bin/systemctl", "stop", gpuRevertTmr); rc != 0 {
		term.UIErr(stderr, "Cannot confirm the card. systemctl exited with status "+strconv.Itoa(rc),
			"To skip the password prompt, run packaging/gpu-passwordless.sh once")
		return rc
	}
	term.UIOK(stdout, "Kept the GPU for VMs. The monitor stays off")
	return 0
}

// activeGPUUnits lists the hand-over units that are active: one per card taken
// or reserved.
func activeGPUUnits() ([]string, error) {
	out, err := exec.Command("/usr/bin/systemctl", "list-units", "--plain", "--no-legend", "--no-pager",
		"--state=active", "scuro-gpu@*.service", "scuro-gpu-reserve@*.service").Output()
	if err != nil {
		return nil, err
	}
	var units []string
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			units = append(units, f[0])
		}
	}
	return units, nil
}

// GPUGiveUnits limits a selected return to that card's take or reserve unit.
func GPUGiveUnits(active []string, addr string) []string {
	if addr == "" {
		return active
	}
	units := []string{"scuro-gpu@" + addr + ".service", "scuro-gpu-reserve@" + addr + ".service"}
	return slices.DeleteFunc(units, func(u string) bool { return !slices.Contains(active, u) })
}

// GPUHandoff takes the card addr for VMs (verb "start") or gives back addr, or
// every card taken when addr is empty (verb "stop"). It starts or stops the
// card's scuro-gpu@ unit; systemd and polkit decide whether this user may, and
// without the rule from packaging/gpu-passwordless.sh, polkit asks for a
// password. Nothing the user types reaches the service except the address,
// which the script checks again as root.
//
// display says the card had a monitor, so a recovery timer is running. confirmed
// means the person already answered for it, and the timer is stopped again.
func GPUHandoff(verb, addr string, stdout, stderr io.Writer, display, confirmed bool) int {
	units := []string{"scuro-gpu@" + addr + ".service"}
	if verb == "stop" {
		resp, err := DaemonCall(helperipc.Request{Op: helperipc.OpList})
		if err != nil {
			DaemonUnreachable(stderr, err)
			return 1
		}
		if resp.Error != "" {
			term.UIErr(stderr, resp.Error)
			return 1
		}
		if msg := GPUBusy(resp, addr); msg != "" {
			term.UIErr(stderr, msg)
			return 1
		}
		active, err := activeGPUUnits()
		if err != nil {
			term.UIErr(stderr, "Could not read active GPU transfers", "Check systemctl list-units 'scuro-gpu*'")
			return 1
		}
		units = GPUGiveUnits(active, addr)
		if len(units) == 0 {
			if addr != "" {
				term.UIErr(stderr, "No active GPU transfer for "+addr, "Check scuro gpu ls")
				return 1
			}
			term.UIOK(stdout, "No card is available for VMs")
			return 0
		}
	}
	for _, unit := range units {
		if rc := RunTool(stdout, stderr, "/usr/bin/systemctl", verb, unit); rc != 0 {
			what := "take the GPU"
			if verb == "stop" {
				what = "return the GPU"
			}
			term.UIErr(stderr, "Cannot "+what+". systemctl exited with status "+strconv.Itoa(rc),
				"Show the reason: journalctl -u "+unit+" -e",
				"To skip the password prompt, run packaging/gpu-passwordless.sh once")
			return rc
		}
	}
	if verb == "start" {
		term.UIOK(stdout, "GPU %s is available for VMs", addr)
		if display && confirmed {
			if rc := GPUKeep(io.Discard, stderr); rc != 0 {
				term.UIWarn(stdout, "The card returns to the host in %d seconds. Keep it for VMs with: scuro gpu keep", GPUConfirmSeconds)
			}
		} else if display {
			term.UIWarn(stdout, "The card returns to the host in %d seconds. Keep it for VMs with: scuro gpu keep", GPUConfirmSeconds)
		}
	} else {
		term.UIOK(stdout, "Returned the GPU to the host")
	}
	return 0
}

// GPUBusy names a running VM that holds the card (any card when addr is empty),
// which would stop give from working.
func GPUBusy(resp *helperipc.Response, addr string) string {
	for _, v := range resp.VMs {
		if len(v.GPUs) > 0 && (addr == "" || slices.Contains(v.GPUs, addr)) {
			return fmt.Sprintf("%s is using the GPU. Stop it first: scuro stop %s", v.Name, v.Name)
		}
	}
	return ""
}

// HoldReason maps trusted reason codes to the same CLI and dashboard text.
func HoldReason(code string) string {
	switch code {
	case "partial_bind":
		return "The change to the vfio-pci driver stopped before it was complete"
	case "reset_or_rebind_failed":
		return "The reset of the card failed, or its driver could not use it again"
	case "cgroup_busy":
		return "Processes of the VM can still be running"
	case "uid_cleanup_failed":
		return "The cleanup of the UID of the VM is not complete"
	case "unrecorded_ownership":
		return "The device belongs to the UID of a VM that Scuro has no record of"
	default:
		return "A cleanup was interrupted, so the UID of the VM is still locked"
	}
}
