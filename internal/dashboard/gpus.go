package dashboard

import (
	"fmt"
	"strings"

	"scuro/internal/app"
	"scuro/internal/gpu"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// cardView is how the GPUs section shows one card: the state word, its colour
// and a short plain note. No commands: the screen says what is true.
func cardView(c helperipc.GPUCard) (state, style, note string) {
	holder := term.Clean(c.Holder)
	if holder == "" {
		holder = "-"
	}
	switch c.State {
	case helperipc.CardHeld:
		return "Held", term.AnsiCyan, "In use by " + holder
	case helperipc.CardQuarantined:
		if c.HoldReason != "" {
			return "Quarantined", term.AnsiRed, "After " + holder + ". " + app.HoldReason(c.HoldReason)
		}
		return "Quarantined", term.AnsiRed, "Kept back after " + holder + ". See the helper journal"
	case helperipc.CardDirty:
		return "Dirty", term.AnsiYellow, "Wiped before the next VM"
	case helperipc.CardHost:
		return "Host", "", "In use by the host"
	case helperipc.CardUnsupported:
		return "Unsupported", term.AnsiDim, gpu.Needs
	case helperipc.CardUnbound:
		if len(c.Problems) == 0 {
			return "Unbound", term.AnsiGreen, "Available for binding when a VM starts"
		}
	}
	if len(c.Problems) > 0 {
		p := []byte(term.Clean(c.Problems[0]))
		if len(p) > 0 && p[0] >= 'a' && p[0] <= 'z' {
			p[0] -= 'a' - 'A'
		}
		return "Blocked", term.AnsiYellow, string(p)
	}
	return "Free", term.AnsiGreen, "Ready for the next VM"
}

// gpuTable draws the GPUs section.
func (m *dashModel) gpuTable(cards []helperipc.GPUCard, w, room int) []string {
	if len(cards) == 0 {
		return []string{m.fit([]seg{{" No graphics cards found", term.AnsiDim}}, w, false, "")}
	}
	cols := []tcol{{head: "CARD"}, {head: "MODEL", drop: 5}, {head: "LINK", drop: 4}, {head: "ID", drop: 2}, {head: "GROUP", drop: 1}, {head: "DRIVER", drop: 3}, {head: "STATE"}, {head: "DETAILS", last: true}}
	var rows [][]tcell
	for _, c := range cards {
		state, style, note := cardView(c)
		group := "-"
		if c.Group >= 0 {
			group = fmt.Sprint(c.Group)
		}
		model, link := m.cardModel(c.Addr)
		rows = append(rows, []tcell{{c.Addr, term.AnsiBold}, {model, ""}, {link, ""}, {c.ID, ""}, {group, ""}, {app.Dash(c.Driver), ""}, {state, style}, {note, ""}})
	}
	note := ""
	if sel := m.stSel[stGPUs]; sel >= 0 && sel < len(cards) {
		_, _, note = cardView(cards[sel])
		if len(cards[sel].Problems) > 1 {
			note = strings.Join(cards[sel].Problems, "; ")
		}
	}
	return m.withDetail(w, room, note, false, func(room int) []string {
		return m.table(cols, rows, m.stSel[stGPUs], w, room)
	})
}

// cardModel names the card at addr and its PCIe link from the host's own
// hardware list ("-" until that has been read).
func (m *dashModel) cardModel(addr string) (model, link string) {
	model, link = "-", "-"
	if m.host == nil {
		return
	}
	for _, g := range m.host.GPUs {
		if g.Addr == addr {
			return app.Dash(g.Name), app.Dash(g.Link)
		}
	}
	return
}

// driveTable draws the Drives section: the host's physical drives, and the
// space left on the file system that holds the images and disks.
func (m *dashModel) driveTable(w, room int) []string {
	if m.host == nil {
		return []string{m.fit([]seg{{" " + m.loading(), ""}}, w, false, "")}
	}
	var out []string
	if h := m.host; h.DataOK {
		used := pctOf(h.Data.Total-h.Data.Free, h.Data.Total)
		out = append(out, m.fit([]seg{{" Free for images and disks: ", term.AnsiDim}, {term.HumanBytes(h.Data.Free), app.UsageStyle(used)}, {" of " + term.HumanBytes(h.Data.Total), term.AnsiDim}}, w, false, ""))
		room--
	}
	drives := m.host.S.Drives
	if len(drives) == 0 {
		return append(out, m.fit([]seg{{" No drives found", term.AnsiDim}}, w, false, ""))
	}
	cols := []tcol{{head: "DRIVE"}, {head: "SIZE"}, {head: "TYPE"}, {head: "MODEL", last: true}}
	var rows [][]tcell
	for _, d := range drives {
		rows = append(rows, []tcell{{d.Name, term.AnsiBold}, {term.HumanBytes(d.Bytes), ""}, {d.Kind, ""}, {app.Dash(d.Model), ""}})
	}
	return append(out, m.table(cols, rows, m.stSel[stDrives], w, room)...)
}
