package vaultformat

import (
	"sort"
	"strings"
)

// StableCmdline matches the guest's original PCR-14 contract. Only the router
// identity (scuro.trust) is per-run; all other boot options remain measured.
func StableCmdline(cmdline string) string {
	var keep []string
	for _, field := range strings.Fields(cmdline) {
		if !strings.HasPrefix(field, "scuro.trust=") {
			keep = append(keep, field)
		}
	}
	return strings.Join(keep, " ")
}

// bootOptions splits a kernel command line into its fields, keeping a quoted
// value (dm-mod.create="...") whole.
func bootOptions(cmdline string) []string {
	var out []string
	var cur strings.Builder
	quoted := false
	for _, r := range cmdline {
		switch {
		case r == '"':
			quoted = !quoted
		case (r == ' ' || r == '\t' || r == '\n') && !quoted:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// bootParts names what a command line measures, part by part: the verified
// image and each volume (by the dm-verity table the kernel builds), and every
// other option by its key. An option that is there twice has both values, and
// "quiet" is not "quiet=".
func bootParts(cmdline string) map[string]string {
	parts := map[string]string{}
	for _, f := range bootOptions(StableCmdline(cmdline)) {
		key, val, _ := strings.Cut(f, "=")
		if key != "dm-mod.create" {
			parts[key] += f + "\x00"
			continue
		}
		for _, dev := range strings.Split(val, ";") {
			name, table, _ := strings.Cut(dev, ",")
			parts["dm:"+name] += table + "\x00"
		}
	}
	return parts
}

// optionNames are the words for the options a policy or build can change.
var optionNames = map[string]string{
	"dm:root":             "image contents",
	"scuro.kernel_sha256": "kernel",
	"scuro.volumes":       "volume mounts",
	"scuro.scratch":       "scratch disk setting",
	"scuro.vault":         "vault protection setting",
	"scuro.tpm":           "TPM setting",
	"scuro.e2e":           "end-to-end encryption setting",
	"scuro.vram_wipe":     "VRAM wipe setting",
	"dm-mod.waitfor":      "number of disks",
}

// BootDiff lists, in words, what differs between the boot a vault was sealed
// to and another boot. It is empty exactly when the two measure the same
// command line, so the vault's key would be released as far as the command
// line goes.
func BootDiff(sealed, now string) []string {
	if StableCmdline(sealed) == StableCmdline(now) {
		return nil
	}
	a, b := bootParts(sealed), bootParts(now)
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	keys := make([]string, 0, len(a)+len(b))
	for k := range a {
		keys = append(keys, k)
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		av, was := a[k]
		bv, is := b[k]
		if was && is && av == bv {
			continue
		}
		switch name, vol := optionNames[k], strings.TrimPrefix(k, "dm:vol-"); {
		case vol != k && !was:
			add("volume " + vol + " added")
		case vol != k && !is:
			add("volume " + vol + " removed")
		case vol != k:
			add("volume " + vol + " contents")
		case name != "":
			add(name)
		default:
			add("boot option " + k)
		}
	}
	if len(out) == 0 {
		out = append(out, "order of boot options")
	}
	return out
}
