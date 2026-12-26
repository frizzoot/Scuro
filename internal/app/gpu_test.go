package app

import (
	"testing"

	"scuro/internal/helperipc"
)

// The desktop can show on the processor's own graphics while the card for VMs
// has no monitor. The hand-over still stops it, so the command must ask.
func TestTakeStopsDesktop(t *testing.T) {
	old := desktopRunning
	t.Cleanup(func() { desktopRunning = old })
	nvidia := helperipc.GPUCard{Addr: "0000:01:00.0", Driver: "nvidia"}
	second := helperipc.GPUCard{Addr: "0000:02:00.0", Driver: "nvidia"}
	intel := helperipc.GPUCard{Addr: "0000:00:02.0", Driver: "i915", State: helperipc.CardUnsupported, Displays: []string{"eDP-1"}}
	monitor := nvidia
	monitor.Displays = []string{"DP-1"}
	for _, c := range []struct {
		name    string
		card    helperipc.GPUCard
		cards   []helperipc.GPUCard
		desktop bool
		want    bool
	}{
		{"only card", nvidia, []helperipc.GPUCard{nvidia}, true, true},
		{"desktop on the processor's graphics", nvidia, []helperipc.GPUCard{intel, nvidia}, true, true},
		{"second card with the same driver", nvidia, []helperipc.GPUCard{nvidia, second}, true, false},
		{"second card, monitor on this one", monitor, []helperipc.GPUCard{monitor, second}, true, true},
		{"no desktop", nvidia, []helperipc.GPUCard{intel, nvidia}, false, false},
	} {
		desktopRunning = func() bool { return c.desktop }
		if got := TakeStopsDesktop(c.cards, c.card); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
