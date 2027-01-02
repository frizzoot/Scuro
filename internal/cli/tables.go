package cli

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// cpuUse shows the guest's CPU use, "-" when it did not report.
func cpuUse(v helperipc.VMInfo) string {
	if v.Stats == nil || v.Stats.CPUPercent < 0 {
		return "-"
	}
	return fmt.Sprintf("%d%%", v.Stats.CPUPercent)
}

// memUse shows used/total guest memory, "-" when it did not report.
func memUse(v helperipc.VMInfo) string {
	if v.Stats == nil || v.Stats.MemTotalMiB <= 0 {
		return "-"
	}
	return term.FormatMiB(v.Stats.MemUsedMiB) + "/" + term.FormatMiB(v.Stats.MemTotalMiB)
}

// memCell is memory use as "80M of 1.9G" for the ps table.
func memCell(v helperipc.VMInfo) string {
	if v.Stats == nil || v.Stats.MemTotalMiB <= 0 {
		return "-"
	}
	return term.FormatMiB(v.Stats.MemUsedMiB) + " of " + term.FormatMiB(v.Stats.MemTotalMiB)
}

// securityLine is the second line under a running VM: its security checks,
// indented under the name. Checks that do not fit tw columns are left off the
// end (0: no limit).
func securityLine(w io.Writer, v helperipc.VMInfo, tw int) string {
	cs := app.SecurityChecks(v)
	width := func(n int) int {
		t := 2
		for i := 0; i < n; i++ {
			t += len(cs[i].Label) + 1 + len(cs[i].Value)
			if i > 0 {
				t += 3
			}
		}
		return t
	}
	n := len(cs)
	for tw > 0 && n > 1 && width(n) > tw {
		n--
	}
	var b strings.Builder
	b.WriteString("  ")
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString("   ")
		}
		b.WriteString(term.Paint(w, term.AnsiDim, cs[i].Label) + " " + term.Paint(w, cs[i].Style, cs[i].Value))
	}
	return b.String()
}

// writeVMs prints the VM list. On a terminal: a header and columns sized to
// their longest value. The default view is short: name (the hostname), LABEL
// only when a VM has a label of its own, state, health, uptime,
// CPU, memory, disk, image, then OWNER only when more than one user owns VMs and
// GPU only when a VM has one. A second line under each running VM lists its
// security checks. `scuro ps -v` adds CID and PID. Piped,
// it prints one line per VM that starts with the name, as scripts expect, with
// new fields only appended.
func writeVMs(w io.Writer, vms []helperipc.VMInfo, verbose bool, now time.Time) {
	up := func(v helperipc.VMInfo) string {
		if v.Started == 0 {
			return "-"
		}
		return app.FormatUptime(now.Unix() - v.Started)
	}
	if !term.IsTTY(w) {
		for _, v := range vms {
			execField := ""
			if v.ExecState != "" {
				execField = " exec=" + v.ExecState
			}
			blocked := ""
			if len(v.NetworkBlocks) > 0 {
				blocked = " network=blocked"
			}
			fmt.Fprintf(w, "%-24s cid=%-6d pid=%-8d gpus=%s image=%s up=%s channel=%s scratch=%s owner=%s tpm=%s e2e=%s state=%s health=%s cpu=%s mem=%s disk=%s inspect=%s%s\n", v.Name, v.CID, v.PID, strings.Join(v.GPUs, ","), app.Dash(v.Image), up(v), app.Dash(v.Channel), app.Dash(v.Scratch), app.Dash(strings.ReplaceAll(v.Owner, " ", "_")), app.Dash(v.TPM), app.E2E(v), app.State(v), app.Health(v), cpuUse(v), memUse(v), app.DiskUse(v), app.Dash(v.Inspect), execField+blocked)
		}
		return
	}
	owners, anyGPU, anyLabel := map[string]bool{}, false, false
	for _, v := range vms {
		owners[v.Owner] = true
		anyGPU = anyGPU || len(v.GPUs) > 0
		anyLabel = anyLabel || (v.Label != "" && v.Label != v.Name)
	}
	mk := func(head string) *term.PsCol { return &term.PsCol{Head: head} }
	name, st, hl, upc, cpuc, memc, diskc := mk("NAME"), mk("STATE"), mk("HEALTH"), mk("UP"), mk("CPU"), mk("MEMORY"), mk("SCRATCH")
	labelc := mk("LABEL")
	vaultc, img, sec, own, gpu := mk("VAULT"), mk("IMAGE"), mk("SECURITY"), mk("OWNER"), mk("GPU")
	cid, pid := mk("CID"), mk("PID")
	execCol := mk("EXEC")
	all := []*term.PsCol{name, labelc, st, hl, execCol, upc, cpuc, memc, diskc, vaultc, img, sec, own, gpu, cid, pid}
	for _, v := range vms {
		stopped := v.State == helperipc.StateStopped
		put := func(c *term.PsCol, text, style string) {
			c.Cells = append(c.Cells, text)
			c.Style = append(c.Style, style)
		}
		put(name, v.Name, term.AnsiBold)
		label := v.Label
		if label == v.Name {
			label = ""
		}
		put(labelc, app.Dash(ShortLabel(label, 32)), "")
		put(execCol, app.Shown(app.Dash(v.ExecState)), "")
		put(st, app.Shown(app.State(v)), app.StateStyle(v))
		put(img, app.Dash(v.Image), term.AnsiCyan)
		put(own, app.Dash(v.Owner), "")
		put(gpu, app.Dash(strings.Join(v.GPUs, ",")), term.AnsiMagenta)
		if stopped {
			// A saved VM that is not running: only who owns it and what it boots.
			for _, c := range []*term.PsCol{hl, upc, cpuc, memc, diskc, vaultc, sec, cid, pid} {
				put(c, "-", term.AnsiDim)
			}
			continue
		}
		put(hl, app.Shown(app.Health(v)), app.HealthStyle(v))
		put(upc, up(v), "")
		// Plain numbers, coloured by load: the dashboard has the bars, and a
		// table that is half bars wastes the width of the window.
		_, cs := app.CPUBar(v)
		put(cpuc, cpuUse(v), cs)
		_, ms := app.MemBar(v)
		put(memc, memCell(v), ms)
		t, ds := app.ScratchUse(v)
		put(diskc, t, ds)
		t, ds = app.VaultUse(v)
		put(vaultc, t, ds)
		put(sec, app.SecuritySummary(v), app.SecurityStyle(v))
		put(cid, fmt.Sprint(v.CID), "")
		put(pid, fmt.Sprint(v.PID), "")
	}
	// Least important first, when the window is too narrow for the table.
	for i, c := range []*term.PsCol{pid, cid, own, gpu, img, vaultc, upc, diskc, execCol, hl, labelc} {
		c.Drop = i + 1
	}
	upc.Right, cpuc.Right, memc.Right, diskc.Right, vaultc.Right, cid.Right, pid.Right = true, true, true, true, true, true, true
	var show []term.PsCol
	for _, c := range all {
		switch c {
		case labelc:
			if !anyLabel {
				continue
			}
		case own:
			if !verbose && len(owners) < 2 {
				continue
			}
		case gpu:
			if !verbose && !anyGPU {
				continue
			}
		case cid, pid:
			if !verbose {
				continue
			}
		}
		show = append(show, *c)
	}
	// ps -v lists every security check on a second line under each running
	// VM; the short view adds one only to report a recovery.
	term.PrintCols(w, show, func(r, tw int) string {
		v := vms[r]
		switch {
		case v.State == helperipc.StateStopped:
			return ""
		case verbose:
			return securityLine(w, v, tw)
		case v.Recovery != "":
			return "  " + term.Paint(w, term.AnsiDim, "Recovery") + " " + term.Paint(w, app.RecoveryStyle(v.Recovery), v.Recovery)
		}
		return ""
	})
}

// writeForwards prints rows. Terminal: header and aligned columns. Otherwise one
// line per forward that still contains the unit name, which scripts grep for.
func writeForwards(w io.Writer, rows []app.ForwardRow) {
	if !term.IsTTY(w) {
		for _, r := range rows {
			fmt.Fprintf(w, "%s %s %s %s\n", r.Unit, r.State, r.Listen, r.Key)
		}
		return
	}
	mk := func(head string) *term.PsCol { return &term.PsCol{Head: head} }
	vm, port, st, listen, key := mk("VM"), mk("PORT"), mk("STATE"), mk("LISTEN"), mk("KEY")
	put := func(c *term.PsCol, text, style string) {
		c.Cells = append(c.Cells, text)
		c.Style = append(c.Style, style)
	}
	for _, r := range rows {
		put(vm, r.Name, term.AnsiBold)
		put(port, r.Port, "")
		put(st, r.State, term.AnsiGreen)
		put(listen, r.Listen, "")
		put(key, r.Key, "")
	}
	key.Drop, st.Drop = 1, 2
	term.PrintCols(w, []term.PsCol{*vm, *port, *st, *listen, *key}, nil)
}

// listForwards asks systemd for the background forwards. Tests replace it.
var listForwards = app.ListForwards

// forwardList is `scuro forward ls`.
func forwardList(asJSON bool, stdout, stderr io.Writer) int {
	rows, err := listForwards()
	if app.OnlyAddressesMissing(err) {
		term.UIWarn(stderr, "%s", term.ErrText(err))
	} else if err != nil {
		hint := "Check the user session: systemctl --user status"
		if errors.Is(err, app.ErrNoUserSession) {
			hint = "Log in directly, not with su or sudo"
		}
		term.UIErr(stderr, "Cannot list background forwards: "+term.ErrText(err), hint)
		return 1
	}
	if asJSON {
		return writeJSON(stdout, stderr, "forwards", rows)
	}
	if len(rows) == 0 {
		term.UINote(stderr, "No background forwards")
		return 0
	}
	writeForwards(stdout, rows)
	return 0
}

// writeImages prints installed images. POLICY says whether `scuro create -from
// IMAGE` would find a policy of the same name. Piped: one line per image,
// "NAME tier=... release=... policy=... [size=BYTES] [boot=...] [error=...]".
func writeImages(w io.Writer, imgs []helperipc.ImageInfo, dirs []string) {
	pol := func(name string) string {
		if p, err := app.FindPolicy(name, dirs); err == nil {
			return p
		}
		return ""
	}
	if !term.IsTTY(w) {
		for _, im := range imgs {
			line := fmt.Sprintf("%s tier=%s release=%s policy=%s", im.Name, app.Dash(im.Tier), app.Dash(strings.TrimPrefix(releaseText(im), "none")), app.Dash(pol(im.Name)))
			if im.StoredBytes > 0 {
				line += fmt.Sprintf(" size=%d", im.StoredBytes)
			}
			if im.Programs != "" {
				line += " programs=" + im.Programs
			}
			if im.Boot != "" {
				line += " boot=" + im.Boot
			}
			if im.Error != "" {
				line += " error=" + im.Error
			}
			fmt.Fprintln(w, line)
		}
		return
	}
	t := term.NewTable("IMAGE", "TIER", "RELEASE", "SIZE", "POLICY")
	for _, im := range imgs {
		if im.Error != "" {
			t.AddStyled([]string{im.Name, "Not usable: " + im.Error}, []string{"", term.AnsiRed})
			continue
		}
		size := "-"
		if im.StoredBytes > 0 {
			size = term.HumanBytes(im.StoredBytes)
		}
		t.AddStyled([]string{im.Name, app.ImageTier(im), app.Shown(releaseText(im)), size, app.Dash(pol(im.Name))}, []string{"", "", "", "", term.AnsiDim})
	}
	t.Print(w)
	for _, im := range imgs {
		if im.Error == "" && im.Release == 0 {
			fmt.Fprintln(w)
			term.UINote(w, "Release none. The image has no rollback protection")
			break
		}
	}
}

// releaseText shows an image's signed release number, or "none" for an
// image signed before release numbers existed.
func releaseText(im helperipc.ImageInfo) string {
	if im.Release == 0 {
		return "none"
	}
	return strconv.FormatUint(im.Release, 10)
}
