package cli

import (
	"fmt"
	"io"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// isoRow is one protection in the list under a start result. good is false
// for a protection that is off, which is shown in the warning colour.
type isoRow struct {
	label, value string
	good         bool
}

// isolationRows says which protections a VM start resolved, with the labels
// and values `scuro ps -v` and the dashboard use. The first five rows are the
// same for every VM, in the same order; Inspect, Disk Hash and Rollback are
// added only when switched off. A channel or TPM still waiting for the guest
// is not a warning.
func isolationRows(v helperipc.VMInfo) []isoRow {
	// A VM never has a network card: with the agent its only path is the
	// router, and without it there is none.
	net := "vSock only"
	if v.NoAgent {
		net = "None"
	}
	rows := []isoRow{
		{"Network", net, true},
		{"Channel", app.Shown(app.Dash(v.Channel)), v.Channel != "plaintext"},
		{"E2E", app.Shown(app.E2E(v)), v.EndToEnd == helperipc.EndToEndOn || v.NoAgent},
		{"Encryption", app.Shown(app.Dash(v.Scratch)), v.Scratch != helperipc.ScratchPlain},
		{"TPM", app.Shown(app.Dash(v.TPM)), true},
	}
	if v.Inspect == helperipc.InspectOff {
		rows = append(rows, isoRow{"Inspect", "Off", false})
	}
	for _, c := range v.ChecksOff {
		switch c {
		case helperipc.CheckDiskHash:
			rows = append(rows, isoRow{"Disk Hash", "Off", false})
		case helperipc.CheckRollback:
			rows = append(rows, isoRow{"Rollback", "Off", false})
		}
	}
	return rows
}

// sizeText writes a size in MiB the same way everywhere: whole MiB below
// 1 GiB, otherwise GiB with one decimal.
func sizeText(mib int) string {
	if mib < 1024 {
		return fmt.Sprintf("%d MiB", mib)
	}
	return fmt.Sprintf("%.1f GiB", float64(mib)/1024)
}

// countText is a count of rules: "1 rule", "3 rules".
func countText(n int) string {
	if n == 1 {
		return "1 rule"
	}
	return fmt.Sprintf("%d rules", n)
}

// startRows is everything a start reports about the VM, one fact per row.
// The size and rule rows come from the policy, and a row for something the VM
// does not have is left out. The last rows are the protections of
// isolationRows.
func startRows(v helperipc.VMInfo) []isoRow {
	var rows []isoRow
	add := func(label, value string) { rows = append(rows, isoRow{label, value, true}) }
	if v.Image != "" {
		add("Image", v.Image)
	}
	if v.Release > 0 {
		add("Release", fmt.Sprint(v.Release))
	}
	if v.Kernel != "" {
		add("Kernel", v.Kernel)
	}
	if v.Programs != "" {
		add("Programs", app.ProgramsText(v.Programs))
	}
	if sp := v.Spec; sp != nil {
		add("vCPUs", fmt.Sprint(sp.VCPUs))
		add("Memory", sizeText(sp.MemoryMiB))
		if sp.ScratchMiB > 0 {
			add("Scratch", sizeText(sp.ScratchMiB))
		}
		if sp.VaultMiB > 0 {
			add("Vault", sizeText(sp.VaultMiB))
		}
	}
	for _, g := range v.GPUs {
		add("GPU", g)
	}
	for _, p := range v.HostPorts {
		add("Host port", fmt.Sprint(p))
	}
	if sp := v.Spec; sp != nil {
		switch {
		case sp.FullInternet:
			rows = append(rows, isoRow{"Egress", policy.FullInternetNote, false})
		case sp.Egress > 0:
			add("Egress", countText(sp.Egress))
		}
		if sp.Routes > 0 {
			add("Routes", countText(sp.Routes))
		}
	}
	return append(rows, isolationRows(v)...)
}

// writeStartSummary prints the rows under a start result, labels and values
// in two columns. A repeated label is written once.
func writeStartSummary(w io.Writer, v helperipc.VMInfo) {
	rows := startRows(v)
	n := 0
	for _, r := range rows {
		n = max(n, len(r.label))
	}
	prev := ""
	for _, r := range rows {
		style := term.AnsiGreen
		if !r.good {
			style = term.AnsiYellow
		}
		label := r.label
		if label == prev {
			label = ""
		}
		prev = r.label
		fmt.Fprintf(w, "    %s  %s\n", term.Paint(w, term.AnsiDim, fmt.Sprintf("%-*s", n, label)), term.Paint(w, style, r.value))
	}
}
