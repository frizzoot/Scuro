package dashboard

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/hostinfo"
	"scuro/internal/term"
)

// The Host screen and the host facts shown on the other screens: what the
// machine is made of (processor, memory, graphics cards, drives, links, what
// it offers for VMs) and how much of it the VMs leave free right now.
//
// All of it is read by the dashboard itself from /proc and /sys (package
// hostinfo), so no daemon request, no privilege and no new dependency is
// involved, and it works the same in read-only mode. The dashboard runs on the
// host, so these are the host's own numbers. Everything read passes through
// fit() on its way to the terminal like any other text.

// opHost is a local operation: read the host. argv holds the process ids of
// the VMs, whose own use is read with it.
const opHost = "dashboard-host"

// hostData is one read of the host.
type hostData struct {
	S         hostinfo.Static
	U         hostinfo.Usage
	GPUs      []hostinfo.GPU
	Links     []hostinfo.Link
	Procs     map[int]hostinfo.Proc
	Data      hostinfo.Space // the file system that holds the VM images and disks
	DataOK    bool           // Data could be measured.
	Limits    *helperipc.HostLimits
	LimitsErr string
}

// readHostLimits queries OpLimits directly so Host › Overview shows fresh
// global limits even before Home has loaded, and never masks a failed refresh.
func readHostLimits(be app.Backend) (*helperipc.HostLimits, string) {
	if be == nil {
		return nil, "Unavailable"
	}
	resp, err := be(helperipc.Request{Op: helperipc.OpLimits})
	if err != nil || resp == nil || resp.Error != "" || resp.Limits == nil {
		return nil, "Unavailable"
	}
	return resp.Limits, ""
}

func formatHostLimitsLine(l *helperipc.HostLimits) string {
	cpu := fmt.Sprintf("%d vCPUs (No limit)", l.VCPUsAllocated)
	if l.VCPULimit > 0 {
		cpu = fmt.Sprintf("%d of %d vCPUs", l.VCPUsAllocated, l.VCPULimit)
	}
	mem := fmt.Sprintf("%s (No limit)", term.SizeMiB(l.MemoryMiBAllocated))
	if l.MemoryMiBLimit > 0 {
		mem = fmt.Sprintf("%s of %s", term.SizeMiB(l.MemoryMiBAllocated), term.SizeMiB(l.MemoryMiBLimit))
	}
	return fmt.Sprintf("Host limits (Allocated): %s · %s", cpu, mem)
}

var hostReader = hostinfo.New("/")

// dataDirs are tried in turn to measure the file system Scuro keeps its images
// and disks on; the first one the user may look at wins.
var dataDirs = []string{"/var/lib/scuro", "/var/lib", "/"}

// devicesEvery is how long the host's cards and links (a walk of /sys) are
// reused between timer reads; usage and processes are read every time.
const devicesEvery = 30 * time.Second

var hostDevices struct {
	mu    sync.Mutex
	at    time.Time
	gpus  []hostinfo.GPU
	links []hostinfo.Link
}

// readHost reads the host. force (a read the user asked for, or after a VM
// changed state) walks the devices again even inside devicesEvery.
func readHost(argv []string, force bool) *hostData {
	h := &hostData{S: hostReader.Static()}
	d := &hostDevices
	d.mu.Lock()
	if force || d.at.IsZero() || time.Since(d.at) >= devicesEvery {
		d.gpus, d.links = hostReader.Devices()
		d.at = time.Now()
	}
	h.GPUs, h.Links = d.gpus, d.links
	d.mu.Unlock()
	h.U = hostReader.Sample()
	var pids []int
	for _, a := range argv {
		if n, err := strconv.Atoi(a); err == nil {
			pids = append(pids, n)
		}
	}
	h.Procs = hostReader.Procs(pids)
	for _, d := range dataDirs {
		if sp, ok := hostinfo.SpaceOf(d); ok {
			h.Data, h.DataOK = sp, true
			break
		}
	}
	return h
}

// hostAction asks for a fresh read of the host, including the VMs now running.
func (m *dashModel) hostAction() *app.DashAction {
	var argv []string
	for _, v := range m.vms {
		if v.PID > 0 && app.State(v) != helperipc.StateStopped {
			argv = append(argv, strconv.Itoa(v.PID))
		}
	}
	return &app.DashAction{Req: helperipc.Request{Op: opHost}, Local: true, Argv: argv}
}

// hostLoad is what the running VMs hold of the host.
type hostLoad struct {
	VMs      int   // VMs whose process could be read
	Unread   int   // running VMs whose process could not be read
	VCPUs    int   // virtual CPUs promised to them
	AllocMiB int64 // memory promised
	RSSMiB   int64 // memory they really take now
}

func (m *dashModel) hostLoad() hostLoad {
	var l hostLoad
	if m.host == nil {
		return l
	}
	for _, v := range m.vms {
		if v.PID <= 0 || app.State(v) == helperipc.StateStopped {
			continue
		}
		p, ok := m.host.Procs[v.PID]
		if !ok {
			l.Unread++
			continue
		}
		l.VMs++
		l.VCPUs += p.VCPUs
		l.AllocMiB += int64(p.MemMiB)
		l.RSSMiB += int64(p.RSSKiB >> 10)
	}
	return l
}

func kib(n uint64) string { return term.HumanBytes(n << 10) }

func pctOf(part, whole uint64) int {
	if whole == 0 {
		return 0
	}
	return int(min(part*100/whole, 100))
}

// bar is a usage bar with its percentage and the colour that goes with it.
func bar(pct, bw int) (string, string) {
	return fmt.Sprintf("%s %3d%%", app.UsageBarW(pct, bw), pct), app.UsageStyle(pct)
}

// noteHostUse keeps the host's processor and memory use for the graphs of the
// Host screen.
func (m *dashModel) noteHostUse() {
	if m.host == nil {
		return
	}
	u := m.host.U
	if u.CPU >= 0 {
		m.cpuHist = pushHistory(m.cpuHist, u.CPU)
	}
	if u.MemTotalKiB > 0 {
		m.memHist = pushHistory(m.memHist, 100-pctOf(u.MemAvailKiB, u.MemTotalKiB))
	}
}

// hostTitle is the host's name for the header.
func (m *dashModel) hostTitle() string {
	if m.host != nil && m.host.S.Hostname != "" {
		return m.host.S.Hostname
	}
	return "Host"
}

// hostStripSegs is the short load summary in the header of the Machines
// screen (processor use and the memory still free), with its colours: the
// words dim, the numbers in the plain, lighter grey of the clock. Empty
// until the first read.
func (m *dashModel) hostStripSegs() []seg {
	if m.host == nil {
		return nil
	}
	u := m.host.U
	segs := []seg{{"Host", term.AnsiDim}}
	if u.CPU >= 0 {
		segs = append(segs, seg{" CPU ", term.AnsiDim}, seg{fmt.Sprintf("%d%%", u.CPU), ""})
	}
	if u.MemTotalKiB > 0 {
		segs = append(segs, seg{" RAM ", term.AnsiDim}, seg{kib(u.MemAvailKiB), ""}, seg{" free", term.AnsiDim})
	}
	if len(segs) == 1 {
		return nil
	}
	return segs
}

// vmHostUse is what one VM's process takes from the host, for the Machines
// and details screens: its promised size and what it really uses.
func (m *dashModel) vmHostUse(v helperipc.VMInfo) (hostinfo.Proc, bool) {
	if m.host == nil || v.PID <= 0 {
		return hostinfo.Proc{}, false
	}
	p, ok := m.host.Procs[v.PID]
	return p, ok
}

func procCPU(p hostinfo.Proc) string {
	if p.CPU < 0 {
		return "-"
	}
	return fmt.Sprintf("%d%% of a core", p.CPU)
}

func tempStyle(c int) string {
	switch {
	case c >= 90:
		return term.AnsiRed
	case c >= 80:
		return term.AnsiYellow
	}
	return ""
}

func short(s string, n int) string {
	r := []rune(term.Clean(s))
	if len(r) > n {
		return string(r[:n])
	}
	return string(r)
}

// hostPanels builds the panels of the Host screen.
func (m *dashModel) hostPanels() []panel {
	h := m.host
	s, u := h.S, h.U
	load := m.hostLoad()

	var av panel
	av.title = "AVAILABLE"
	free := s.CPU.Threads - load.VCPUs
	st := ""
	if free < 0 {
		st = term.AnsiYellow
	}
	// What VMs reserve comes from the VM list and their processes. Without
	// the list, or with a process that could not be read, it is not known:
	// never shown as nothing reserved. Free memory is measured on its own.
	unknown, why := m.listErr != "" || !m.loaded, "The VM list cannot be read"
	if !m.loaded && m.listErr == "" {
		why = "Reading the VM list"
	}
	if s.CPU.Threads > 0 {
		v := fmt.Sprintf("%d of %d threads unreserved", max(free, 0), s.CPU.Threads)
		switch {
		case unknown:
			v, st = fmt.Sprintf("Unknown of %d threads", s.CPU.Threads), term.AnsiDim
		case load.Unread > 0:
			v, st = fmt.Sprintf("At most %d of %d threads unreserved", max(free, 0), s.CPU.Threads), term.AnsiDim
		case free < 0:
			v = fmt.Sprintf("%d over (%d vCPUs on %d threads)", -free, load.VCPUs, s.CPU.Threads)
		}
		av.kv("CPU", v, st)
	}
	if u.MemTotalKiB > 0 {
		av.kv("Memory", kib(u.MemAvailKiB)+" free", app.UsageStyle(100-pctOf(u.MemAvailKiB, u.MemTotalKiB)))
		promised := fmt.Sprintf("%s for %d %s", term.HumanBytes(uint64(load.AllocMiB)<<20), load.VMs, term.Plural(load.VMs, "VM", "VMs"))
		pst := ""
		switch {
		case unknown:
			promised, pst = "Unknown. "+why, term.AnsiDim
		case load.Unread > 0:
			promised, pst = "At least "+promised, term.AnsiDim
		}
		av.kv("Promised", promised, pst)
	}
	if h.DataOK {
		used := pctOf(h.Data.Total-h.Data.Free, h.Data.Total)
		av.kv("Disk", term.HumanBytes(h.Data.Free)+" free", app.UsageStyle(used))
	}
	if load.Unread > 0 {
		av.kv("Unread", fmt.Sprintf("%d %s", load.Unread, term.Plural(load.Unread, "VM", "VMs")), term.AnsiDim)
	}
	switch {
	case h.Limits != nil:
		l := h.Limits
		cpu := fmt.Sprintf("%d vCPUs · No limit", l.VCPUsAllocated)
		if l.VCPULimit > 0 {
			cpu = fmt.Sprintf("%d of %d vCPUs", l.VCPUsAllocated, l.VCPULimit)
		}
		mem := fmt.Sprintf("%s · No limit", term.SizeMiB(l.MemoryMiBAllocated))
		if l.MemoryMiBLimit > 0 {
			mem = fmt.Sprintf("%s of %s", term.SizeMiB(l.MemoryMiBAllocated), term.SizeMiB(l.MemoryMiBLimit))
		}
		av.kv("Allocated CPU", cpu, "")
		av.kv("Allocated Mem", mem, "")
	case h.LimitsErr != "":
		av.kv("Allocated", h.LimitsErr, term.AnsiDim)
	}

	var sy panel
	sy.title = "SYSTEM"
	sy.kv("Machine", app.Dash(s.Machine), "")
	sy.kv("Firmware", app.Dash(s.Firmware), "")
	sy.kv("OS", app.Dash(s.OS), "")
	sy.kv("Kernel", app.Dash(s.Kernel+" "+s.Arch), "")
	if u.UptimeSec > 0 {
		sy.kv("Uptime", app.FormatUptime(u.UptimeSec), "")
	}

	var cp panel
	cp.title = "PROCESSOR"
	cp.kv("Model", app.Dash(s.CPU.Model), term.AnsiBold)
	cp.kv("Cores", fmt.Sprintf("%d cores, %d threads", s.CPU.Cores, s.CPU.Threads)+sockets(s.CPU.Sockets), "")
	if s.CPU.MaxMHz > 0 {
		cp.kv("Clock", fmt.Sprintf("up to %.1f GHz", float64(s.CPU.MaxMHz)/1000), "")
	}
	if u.CPU >= 0 {
		v, vs := bar(u.CPU, 10)
		cp.kv("Use", v, vs)
		if m.fine && len(m.cpuHist) > 1 {
			cp.kv("History", brailleGraph(m.cpuHist, historyCells), vs)
		}
	}
	if u.Load != [3]float64{} {
		cp.kv("Load", fmt.Sprintf("%.2f  %.2f  %.2f", u.Load[0], u.Load[1], u.Load[2]), "")
	}
	if u.TempC >= 0 {
		cp.kv("Temp", fmt.Sprintf("%d °C", u.TempC), tempStyle(u.TempC))
	}

	var me panel
	me.title = "MEMORY"
	if u.MemTotalKiB > 0 {
		used := 100 - pctOf(u.MemAvailKiB, u.MemTotalKiB)
		v, vs := bar(used, 10)
		me.kv("Total", kib(u.MemTotalKiB), "")
		me.kv("Use", v, vs)
		if m.fine && len(m.memHist) > 1 {
			me.kv("History", brailleGraph(m.memHist, historyCells), vs)
		}
		me.kv("Free", kib(u.MemAvailKiB), "")
		// Like the reservations: the VMs' memory comes from the VM list,
		// so without it the value is unknown, never zero.
		vmMem, vst := term.HumanBytes(uint64(load.RSSMiB)<<20)+" in use", ""
		switch {
		case unknown:
			vmMem, vst = "Unknown", term.AnsiDim
		case load.Unread > 0:
			vmMem, vst = "At least "+vmMem, term.AnsiDim
		}
		me.kv("VMs", vmMem, vst)
		if u.SwapTotalKiB > 0 {
			me.kv("Swap", kib(u.SwapTotalKiB-u.SwapFreeKiB)+" of "+kib(u.SwapTotalKiB), "")
		}
	} else {
		me.plainRow("Not reported", term.AnsiDim)
	}

	var gp panel
	gp.title = "GRAPHICS"
	if len(h.GPUs) == 0 {
		gp.plainRow("No graphics card found", term.AnsiDim)
	}
	for i, g := range h.GPUs {
		if i > 0 {
			gp.plainRow("", "")
		}
		gp.kv("Card", g.Name, term.AnsiBold)
		gp.kv("Address", strings.TrimPrefix(g.Addr, "0000:")+" ("+g.ID+")", "")
		gp.kv("Driver", app.Dash(g.Driver), "")
		if g.Link != "" {
			link := g.Link
			if g.LinkMax != "" && g.LinkMax != g.Link {
				link += " (max " + strings.TrimPrefix(g.LinkMax, "PCIe ") + ")"
			}
			gp.kv("Link", link, "")
		}
		if g.VRAMMiB > 0 {
			gp.kv("Memory", term.HumanBytes(uint64(g.VRAMMiB)<<20), "")
		}
		if g.TempC >= 0 {
			gp.kv("Temp", fmt.Sprintf("%d °C", g.TempC), tempStyle(g.TempC))
		}
	}

	var sg panel
	sg.title = "STORAGE"
	if len(s.Drives) == 0 {
		sg.plainRow("No drives found", term.AnsiDim)
	}
	for _, d := range s.Drives {
		sg.kv(short(d.Name, 9), term.HumanBytes(d.Bytes)+" "+d.Kind+" "+d.Model, "")
	}
	if h.DataOK {
		used := pctOf(h.Data.Total-h.Data.Free, h.Data.Total)
		v, vs := bar(used, 10)
		sg.kv("Data", v, vs)
		sg.kv("", term.HumanBytes(h.Data.Free)+" free of "+term.HumanBytes(h.Data.Total), term.AnsiDim)
	}

	var nw panel
	nw.title = "NETWORK"
	if len(h.Links) == 0 {
		nw.plainRow("No physical link found", term.AnsiDim)
	}
	for _, l := range h.Links {
		state, style := "Down", term.AnsiYellow
		if l.Up {
			state, style = "Up", term.AnsiGreen
			if l.Mbps > 0 {
				state += " " + linkSpeed(l.Mbps)
			}
		}
		nw.kv(short(l.Name, 9), l.Kind+", "+state, style)
	}

	var vt panel
	vt.title = "VIRTUALIZATION"
	vt.kv("CPU", app.Dash(s.Virt.Extension), choice(s.Virt.Extension != ""))
	vt.kv("KVM", availability(s.Virt.KVM), choice(s.Virt.KVM))
	iommu := "Off"
	if g := s.Virt.IOMMUGroups; g > 0 {
		iommu = fmt.Sprintf("%d groups", g)
	}
	vt.kv("IOMMU", iommu, choice(s.Virt.IOMMUGroups > 0))
	vt.kv("TPM", map[bool]string{true: "Present", false: "None"}[s.Virt.TPM], choice(s.Virt.TPM))
	vt.kv("Enclaves", dash2(s.Virt.Confidential, "Not available"), term.AnsiDim)
	return []panel{av, sy, cp, me, gp, sg, nw, vt}
}

func sockets(n int) string {
	if n > 1 {
		return fmt.Sprintf(", %d sockets", n)
	}
	return ""
}

func linkSpeed(mbps int) string {
	if mbps >= 1000 && mbps%1000 == 0 {
		return fmt.Sprintf("%d Gbps", mbps/1000)
	}
	return fmt.Sprintf("%d Mbps", mbps)
}

func availability(ok bool) string {
	if ok {
		return "Available"
	}
	return "Missing"
}

// choice colours a capability: green when present, yellow when VMs lose
// something because it is missing.
func choice(ok bool) string {
	if ok {
		return term.AnsiGreen
	}
	return term.AnsiYellow
}

func dash2(s, other string) string {
	if s == "" {
		return other
	}
	return s
}

// hostScreen draws the Host screen: a compact two-line summary strip when
// space permits, followed by the hardware panels side by side.
func (m *dashModel) hostScreen(w, room int) []string {
	if m.host == nil {
		return []string{m.fit([]seg{{" " + m.loading(), ""}}, w, false, "")}
	}
	var all []string
	if !m.monitor && w >= 72 {
		if strip := m.hostSummaryStrip(w); len(strip) > 0 {
			all = append(all, strip...)
			all = append(all, "")
		}
	}
	all = append(all, m.columns(m.hostPanels(), infoColumns(w), w)...)
	return m.pageWindow(all, room, w, &m.hostTop)
}

func (m *dashModel) hostSummaryStrip(w int) []string {
	h := m.host
	compact := w < 84
	var cpuVal, cpuLbl, cpuSt string
	var memVal, memLbl, memSt string
	switch {
	case h.Limits != nil:
		l := h.Limits
		if l.VCPULimit > 0 {
			pct := min(100, (l.VCPUsAllocated*100+l.VCPULimit/2)/l.VCPULimit)
			cpuVal = fmt.Sprintf("%d / %d vCPUs", l.VCPUsAllocated, l.VCPULimit)
			if compact {
				cpuLbl = fmt.Sprintf("CPU %d%%", pct)
			} else {
				cpuLbl = fmt.Sprintf("CPU allocated %d%%", pct)
			}
			cpuSt = app.UsageStyle(pct)
		} else {
			cpuVal = fmt.Sprintf("%d vCPUs", l.VCPUsAllocated)
			cpuLbl = "CPU · No limit"
		}
		if l.MemoryMiBLimit > 0 {
			pct := min(100, int((int64(l.MemoryMiBAllocated)*100+int64(l.MemoryMiBLimit)/2)/int64(l.MemoryMiBLimit)))
			memVal = fmt.Sprintf("%s / %s", term.SizeMiB(l.MemoryMiBAllocated), term.SizeMiB(l.MemoryMiBLimit))
			if compact {
				memLbl = fmt.Sprintf("Mem %d%%", pct)
			} else {
				memLbl = fmt.Sprintf("Mem allocated %d%%", pct)
			}
			memSt = app.UsageStyle(pct)
		} else {
			memVal = term.SizeMiB(l.MemoryMiBAllocated)
			memLbl = "Mem · No limit"
		}
	default:
		cpuVal, cpuLbl, cpuSt = "Unavailable", "CPU allocated", term.AnsiDim
		memVal, memLbl, memSt = "Unavailable", "Mem allocated", term.AnsiDim
		if compact {
			cpuLbl, memLbl = "CPU limit", "Mem limit"
		}
	}

	diskVal, diskLbl, diskSt := "Unavailable", "Storage", term.AnsiDim
	if h.DataOK {
		used := pctOf(h.Data.Total-h.Data.Free, h.Data.Total)
		diskVal = term.HumanBytes(h.Data.Free)
		diskLbl = "Storage free"
		if compact {
			diskLbl = "Disk free"
		}
		diskSt = app.UsageStyle(used)
	}

	sensorVal, sensorLbl, sensorSt := fmt.Sprintf("%.2f", h.U.Load[0]), "Load average", ""
	if compact {
		sensorLbl = "Host load"
	}
	if h.U.TempC > 0 {
		sensorVal = fmt.Sprintf("%d°C", h.U.TempC)
		sensorLbl = "CPU temperature"
		if compact {
			sensorLbl = "CPU temp"
		}
		sensorSt = tempStyle(h.U.TempC)
	}

	return m.summaryStrip([]summaryTile{
		{value: cpuVal, valueStyle: cpuSt, label: cpuLbl},
		{value: memVal, valueStyle: memSt, label: memLbl},
		{value: diskVal, valueStyle: diskSt, label: diskLbl},
		{value: sensorVal, valueStyle: sensorSt, label: sensorLbl},
	}, w)
}

// hostKey handles keys on the Host screen.
func (m *dashModel) hostKey(k dashKey) *app.DashAction {
	k, handled, act := m.globalKey(k)
	if handled {
		return act
	}
	switch k.code {
	case keyUp:
		m.hostTop = max(m.hostTop-1, 0)
	case keyDown:
		m.hostTop++
	case keyPgUp:
		m.hostTop = max(m.hostTop-10, 0)
	case keyPgDn:
		m.hostTop += 10
	case keyHome:
		m.hostTop = 0
	case keyEnd:
		m.hostTop = 1 << 20 // hostScreen brings it back to the last line
	case keyRune:
		switch k.r {
		case 'r':
			return m.hostAction()
		}
	}
	return nil
}
