package agent

import "testing"

func TestParseVRAMWipe(t *testing.T) {
	for cmdline, want := range map[string]VRAMWipe{
		"console=ttyS0 ro":                          {},
		"ro scuro.vram_wipe=off":                    {},
		"ro scuro.vram_wipe=exit":                   {Exit: true},
		"ro scuro.vram_wipe=first,exit init=/a":     {First: true, Exit: true},
		"ro scuro.vram_wipe=bogus":                  {},
		"xscuro.vram_wipe=exit":                     {},
		"scuro.vram_wipe=first scuro.vram_wipe=off": {},
	} {
		if got := ParseVRAMWipe(cmdline); got != want {
			t.Errorf("%q: got %+v, want %+v", cmdline, got, want)
		}
	}
}
