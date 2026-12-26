package dashboard

import (
	"fmt"

	"scuro/internal/app"
	"scuro/internal/term"
)

// imageKernelCell is the KERNEL column of the Images table for one image.
func imageKernelCell(list []app.ImageKernel, name string) (string, string) {
	for _, ik := range list {
		if ik.Image != name {
			continue
		}
		switch ik.State {
		case "own":
			return "Own", ""
		case "older":
			return app.Dash(ik.Version) + " (Older)", term.AnsiYellow
		}
		return app.Dash(ik.Version), ""
	}
	return "-", ""
}

// kernelTable is the Kernels section: the guest kernels on this machine and how
// many installed images boot each, or were built with an older one.
func (m *dashModel) kernelTable(d *app.StorageData, w, room int) []string {
	cols := []tcol{{head: "VERSION", mid: true}, {head: "STATUS"}, {head: "RELEASE", drop: 2}, {head: "IMAGES", drop: 1}, {head: "KIND", last: true}}
	older := 0
	for _, ik := range d.ImageKernels {
		if ik.State == "older" {
			older++
		}
	}
	var rows [][]tcell
	for _, k := range d.Kernels {
		if k.Error != "" {
			label, style := "Verification Failed", term.AnsiRed
			if k.Error == "not found" {
				label = "Required Kernel Missing"
				if k.Kind == "gpu" {
					label, style = "Not Installed (Optional)", term.AnsiDim
				} else if k.Kind == "custom" {
					label = "Custom Kernel File Is Missing"
				}
			}
			rows = append(rows, []tcell{{"-", ""}, {label, style}, {"-", ""}, {"-", ""}, {app.KindLabel(k.Kind), term.AnsiBold}})
			continue
		}
		n := 0
		for _, ik := range d.ImageKernels {
			if ik.State == "current" && ik.SHA256 == k.SHA256 {
				n++
			}
		}
		release := "-"
		if k.Label == "managed" && k.Release > 0 {
			release = fmt.Sprint(k.Release)
		}
		rows = append(rows, []tcell{{k.Version, ""}, kernelLabelCell(k), {release, ""}, {fmt.Sprint(n), ""}, {app.KindLabel(k.Kind), term.AnsiBold}})
	}
	if len(d.Kernels) == 0 {
		return []string{m.fit([]seg{{" No guest kernels installed", term.AnsiDim}}, w, false, "")}
	}
	out := m.table(cols, rows, m.stSel[stKernels], w, room-3)
	note, style := "New builds use these kernels. Existing images keep their kernels", term.AnsiDim
	if sel := m.stSel[stKernels]; sel >= 0 && sel < len(d.Kernels) && d.Kernels[sel].Error != "" {
		k := d.Kernels[sel]
		switch {
		case k.Error == "not found" && k.Kind == "gpu":
			note = "The GPU kernel is optional. Only GPU images need it"
		case k.Error == "not found" && k.Kind == "custom":
			note, style = "The custom kernel file is missing. Correct its path or remove the setting", term.AnsiYellow
		case k.Error == "not found":
			note, style = "The CPU kernel is required. Install a signed kernel release", term.AnsiYellow
		default:
			note, style = "This kernel cannot be verified. Install a signed kernel release again", term.AnsiRed
		}
	} else if older > 0 {
		note, style = fmt.Sprintf("%d %s built with an older kernel. Build again to get its fixes", older, term.Plural(older, "image was", "images were")), term.AnsiYellow
	}
	out = append(out, "", m.fit([]seg{{" " + note, style}}, w, false, ""))
	return out
}

// kernelLabelCell distinguishes authenticated release selection from an explicit custom file.
func kernelLabelCell(k app.KernelInfo) tcell {
	switch k.Label {
	case "managed":
		return tcell{"Trusted Publisher", term.AnsiGreen}
	case "custom":
		return tcell{"Custom", term.AnsiYellow}
	}
	return tcell{"Unnamed Build", term.AnsiYellow}
}
