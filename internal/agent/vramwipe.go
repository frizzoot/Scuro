package agent

import "strings"

// VRAMWipePath is the wipe tool in GPU images (images/gpu/vram-wipe.c).
const VRAMWipePath = "/usr/lib/scuro/vram-wipe"

// WipeCmdlineKey is the kernel command line option the host uses to say what
// to do about GPU memory: "exit", "first,exit" or "off".
const WipeCmdlineKey = "scuro.vram_wipe"

// VRAMWipe says when the agent zeroes GPU memory.
type VRAMWipe struct {
	First bool // before the workload: the card may hold an earlier VM's data
	Exit  bool // after the workload has exited
}

// ParseVRAMWipe reads the option from a kernel command line. Absent or
// unknown values mean no wipe; the host always sets the option for GPU VMs,
// and for non-GPU VMs there is nothing to wipe.
func ParseVRAMWipe(cmdline string) VRAMWipe {
	var w VRAMWipe
	for _, f := range strings.Fields(cmdline) {
		v, ok := strings.CutPrefix(f, WipeCmdlineKey+"=")
		if !ok {
			continue
		}
		w = VRAMWipe{}
		for _, part := range strings.Split(v, ",") {
			switch part {
			case "first":
				w.First = true
			case "exit":
				w.Exit = true
			}
		}
	}
	return w
}
