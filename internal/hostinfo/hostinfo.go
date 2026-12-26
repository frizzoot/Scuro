// Package hostinfo reads what the machine is made of and how busy it is, for
// the dashboard: processor, memory, graphics cards, drives, network links,
// virtualization support. Everything comes from /proc and /sys with the
// standard library; nothing is executed, nothing is written, and a missing
// file only leaves its field empty.
//
// Text from the machine (firmware strings, device models) is untrusted: it is
// reduced to printable characters here, and the dashboard cleans it again
// before it reaches a terminal.
package hostinfo

import (
	"bufio"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Static is what does not change while the host runs.
type Static struct {
	Hostname string
	Machine  string // vendor and product, or the board when the product name is a placeholder
	Firmware string // firmware version and date
	OS       string
	Kernel   string
	Arch     string
	CPU      CPU
	MemKiB   uint64
	Drives   []Drive
	Virt     Virt
}

// CPU is the processor package(s).
type CPU struct {
	Model   string
	Sockets int
	Cores   int
	Threads int
	MaxMHz  int // 0 when unknown
}

// Virt is what the host offers for running VMs.
type Virt struct {
	Extension    string // "VT-x", "AMD-V", "EL2" (ARM) or ""
	KVM          bool
	IOMMUGroups  int    // 0 means the IOMMU is off or missing
	Confidential string // "SEV-SNP", "SEV", "TDX" or ""
	TPM          bool   // a TPM 2.0 chip is present on the host
}

// Drive is a physical block device.
type Drive struct {
	Name  string
	Model string
	Bytes uint64
	Kind  string // "NVMe", "SSD", "HDD" or "Removable"
}

// GPU is a display-class PCI device.
type GPU struct {
	Addr    string
	ID      string // vendor:device
	Name    string
	Driver  string
	VRAMMiB int64  // 0 when the driver does not say
	Link    string // "PCIe 4.0 x16" as it is now
	LinkMax string // as the slot and card allow
	TempC   int    // -1 when unknown
}

// Link is a physical network interface.
type Link struct {
	Name   string
	Kind   string // "Ethernet" or "Wi-Fi"
	Up     bool
	Mbps   int // 0 when unknown
	Driver string
}

// Usage is how busy the host is right now.
type Usage struct {
	CPU          int // percent over the last interval; -1 while unknown
	Load         [3]float64
	MemTotalKiB  uint64
	MemAvailKiB  uint64
	SwapTotalKiB uint64
	SwapFreeKiB  uint64
	UptimeSec    int64
	TempC        int // processor temperature; -1 when unknown
}

// Proc is what one VM process takes from the host.
type Proc struct {
	VCPUs  int    // from its command line; 0 when unreadable
	MemMiB int    // as above
	RSSKiB uint64 // resident memory
	CPU    int    // percent of one core over the last interval; -1 while unknown
}

// Reader reads from a file tree (the real one is "/"). It keeps the earlier
// counters the percentages are computed from, so one Reader is kept for the
// life of the dashboard. Safe for concurrent use.
type Reader struct {
	root string

	cpuMu     sync.Mutex // the processor's last ticks, also during the first pause
	prevBusy  uint64
	prevTotal uint64
	haveCPU   bool
	lastCPU   int

	mu       sync.Mutex
	prevProc map[int]procMark
	static   *Static
	ids      map[string]string
}

type procMark struct {
	ticks uint64
	at    time.Time
}

// New returns a Reader of the tree under root.
func New(root string) *Reader {
	return &Reader{root: root, prevProc: map[int]procMark{}, ids: map[string]string{}}
}

func (r *Reader) path(p string) string { return filepath.Join(r.root, p) }

func (r *Reader) read(p string) string {
	b, err := os.ReadFile(r.path(p))
	if err != nil {
		return ""
	}
	if len(b) > 1<<20 {
		b = b[:1<<20]
	}
	return string(b)
}

// line is a one-line file, trimmed and reduced to printable text.
func (r *Reader) line(p string) string { return printable(strings.TrimSpace(r.read(p))) }

func printable(s string) string {
	s = strings.Map(func(c rune) rune {
		if unicode.IsPrint(c) {
			return c
		}
		return ' '
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

func (r *Reader) num(p string) (int64, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(r.read(p)), 0, 64)
	return n, err == nil
}

func (r *Reader) exists(p string) bool {
	_, err := os.Stat(r.path(p))
	return err == nil
}

func (r *Reader) names(dir string) []string {
	es, err := os.ReadDir(r.path(dir))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

func (r *Reader) linkBase(p string) string {
	t, err := os.Readlink(r.path(p))
	if err != nil {
		return ""
	}
	return filepath.Base(t)
}

// Static reads the unchanging facts once and remembers them.
func (r *Reader) Static() Static {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.static == nil {
		s := r.readStatic()
		r.static = &s
	}
	return *r.static
}

func (r *Reader) readStatic() Static {
	s := Static{Arch: runtime.GOARCH, Kernel: r.line("proc/sys/kernel/osrelease")}
	s.Hostname, _ = os.Hostname()
	s.Hostname = printable(s.Hostname)
	s.OS = osName(r.read("etc/os-release"))
	s.Machine = machine(r)
	if v := r.line("sys/class/dmi/id/bios_version"); v != "" {
		s.Firmware = v
		if d := r.line("sys/class/dmi/id/bios_date"); d != "" {
			s.Firmware += ", " + d
		}
	}
	var flags string
	s.CPU, flags = r.cpu()
	mem := parseKV(r.read("proc/meminfo"))
	s.MemKiB = mem["MemTotal"]
	s.Drives = r.drives()
	s.Virt = r.virt(flags)
	return s
}

func osName(osr string) string {
	for _, l := range strings.Split(osr, "\n") {
		if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
			return printable(strings.Trim(v, `"'`))
		}
	}
	return ""
}

func machine(r *Reader) string {
	// A small ARM computer has a device tree and no DMI. The text ends with
	// a zero byte.
	if m := strings.TrimRight(r.read("sys/firmware/devicetree/base/model"), "\x00\n"); m != "" {
		return printable(m)
	}
	product := r.line("sys/class/dmi/id/product_name")
	switch strings.ToLower(product) {
	case "", "system product name", "to be filled by o.e.m.", "default string", "not applicable", "none":
		product = ""
	}
	vendor := r.line("sys/class/dmi/id/sys_vendor")
	if product != "" {
		if vendor != "" && !strings.HasPrefix(product, vendor) {
			return vendor + " " + product
		}
		return product
	}
	b := r.line("sys/class/dmi/id/board_name")
	if b == "" {
		return ""
	}
	if bv := r.line("sys/class/dmi/id/board_vendor"); bv != "" {
		return bv + " " + b
	}
	return b
}

func parseKV(s string) map[string]uint64 {
	out := map[string]uint64{}
	for _, l := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) == 0 {
			continue
		}
		if n, err := strconv.ParseUint(f[0], 10, 64); err == nil {
			out[strings.TrimSpace(k)] = n
		}
	}
	return out
}

// cpu summarizes /proc/cpuinfo. flags is the first processor's flag line.
func (r *Reader) cpu() (CPU, string) {
	return parseCPUInfo(r.read("proc/cpuinfo"), r)
}

// armCores names the cores of ARM's own design, by the part number in
// /proc/cpuinfo. The kernel shows no name there.
var armCores = map[string]string{
	"0xd03": "Cortex-A53", "0xd04": "Cortex-A35", "0xd05": "Cortex-A55", "0xd07": "Cortex-A57",
	"0xd08": "Cortex-A72", "0xd09": "Cortex-A73", "0xd0a": "Cortex-A75", "0xd0b": "Cortex-A76",
	"0xd0c": "Neoverse-N1", "0xd0d": "Cortex-A77", "0xd40": "Neoverse-V1", "0xd41": "Cortex-A78",
	"0xd44": "Cortex-X1", "0xd46": "Cortex-A510", "0xd47": "Cortex-A710", "0xd48": "Cortex-X2",
	"0xd49": "Neoverse-N2", "0xd4d": "Cortex-A715", "0xd4e": "Cortex-X3", "0xd4f": "Neoverse-V2",
	"0xd80": "Cortex-A520", "0xd81": "Cortex-A720", "0xd82": "Cortex-X4", "0xd84": "Neoverse-V3",
	"0xd85": "Cortex-X925", "0xd87": "Cortex-A725", "0xd8e": "Neoverse-N3",
}

// armCore names one core. Another company's core has only numbers here.
func armCore(implementer, part string) string {
	if name := armCores[part]; name != "" && implementer == "0x41" {
		return "ARM " + name
	}
	return printable("ARM core " + implementer + " " + part)
}

func parseCPUInfo(text string, r *Reader) (CPU, string) {
	var c CPU
	var implementer string
	var arm []string // the kinds of ARM cores. A CPU can have two or three
	var flags string
	sockets := map[string]bool{}
	cores := map[string]bool{}
	var phys, core string
	flush := func() {
		if phys != "" || core != "" {
			sockets[phys] = true
			cores[phys+"/"+core] = true
		}
		phys, core = "", ""
	}
	for _, l := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "processor":
			flush()
			c.Threads++
		case "model name", "Model", "Hardware", "cpu model":
			if c.Model == "" {
				c.Model = printable(v)
			}
		case "physical id":
			phys = v
		case "core id":
			core = v
		case "CPU implementer":
			implementer = v
		case "CPU part":
			if name := armCore(implementer, v); !slices.Contains(arm, name) {
				arm = append(arm, name)
			}
		case "flags", "Features":
			if flags == "" {
				flags = v
			}
		}
	}
	flush()
	if len(arm) > 0 {
		c.Model = strings.Join(arm, ", ") // "Model" is the computer there
	}
	c.Sockets, c.Cores = len(sockets), len(cores)
	if c.Sockets == 0 {
		c.Sockets, c.Cores = 1, c.Threads
	}
	for _, rep := range []string{"(R)", "(TM)", "(tm)", "(r)", " CPU", " Processor"} {
		c.Model = strings.ReplaceAll(c.Model, rep, "")
	}
	c.Model = strings.Join(strings.Fields(c.Model), " ")
	if r != nil {
		if khz, ok := r.num("sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq"); ok && khz > 0 {
			c.MaxMHz = int(khz / 1000)
		}
	}
	return c, flags
}

func (r *Reader) virt(flags string) Virt {
	var v Virt
	v.KVM = r.exists("dev/kvm")
	for _, f := range strings.Fields(flags) {
		switch f {
		case "vmx":
			v.Extension = "VT-x"
		case "svm":
			v.Extension = "AMD-V"
		case "asimd": // every 64-bit ARM CPU. KVM is there only if Linux has EL2
			if v.KVM {
				v.Extension = "EL2"
			}
		}
	}
	v.IOMMUGroups = len(r.names("sys/kernel/iommu_groups"))
	yes := func(p string) bool {
		s := strings.ToLower(strings.TrimSpace(r.read(p)))
		return s == "y" || s == "1"
	}
	switch {
	case yes("sys/module/kvm_amd/parameters/sev_snp"):
		v.Confidential = "SEV-SNP"
	case yes("sys/module/kvm_amd/parameters/sev"):
		v.Confidential = "SEV"
	case yes("sys/module/kvm_intel/parameters/tdx"):
		v.Confidential = "TDX"
	}
	v.TPM = r.exists("sys/class/tpm/tpm0")
	return v
}

func (r *Reader) drives() []Drive {
	var out []Drive
	for _, n := range r.names("sys/block") {
		if virtualBlock(n) {
			continue
		}
		if t, err := os.Readlink(r.path("sys/block/" + n)); err == nil && strings.Contains(t, "/virtual/") {
			continue
		}
		sectors, _ := r.num("sys/block/" + n + "/size")
		if sectors <= 0 {
			continue
		}
		d := Drive{Name: printable(n), Bytes: uint64(sectors) * 512}
		model := r.line("sys/block/" + n + "/device/model")
		if v := r.line("sys/block/" + n + "/device/vendor"); v != "" && !strings.HasPrefix(model, v) && !strings.HasPrefix(n, "nvme") {
			model = v + " " + model
		}
		d.Model = strings.TrimSpace(model)
		rot, _ := r.num("sys/block/" + n + "/queue/rotational")
		rem, _ := r.num("sys/block/" + n + "/removable")
		switch {
		case strings.HasPrefix(n, "nvme"):
			d.Kind = "NVMe"
		case rem == 1:
			d.Kind = "Removable"
		case rot == 1:
			d.Kind = "HDD"
		default:
			d.Kind = "SSD"
		}
		out = append(out, d)
	}
	return out
}

// virtualBlock is true for devices that are not physical drives.
func virtualBlock(n string) bool {
	for _, p := range []string{"loop", "ram", "zram", "dm-", "md", "sr", "fd", "nbd"} {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// Devices reads the parts that can change while the host runs: graphics
// cards (a card handed to a VM changes driver) and network links.
func (r *Reader) Devices() ([]GPU, []Link) { return r.gpus(), r.links() }

var vendors = map[string]string{
	"10de": "NVIDIA", "1002": "AMD", "1022": "AMD", "8086": "Intel", "1a03": "ASPEED",
	"1234": "QEMU", "15ad": "VMware", "1af4": "Red Hat",
}

func (r *Reader) gpus() []GPU {
	var out []GPU
	for _, a := range r.names("sys/bus/pci/devices") {
		base := "sys/bus/pci/devices/" + a
		class := r.line(base + "/class")
		if !strings.HasPrefix(class, "0x03") {
			continue
		}
		ven := strings.TrimPrefix(r.line(base+"/vendor"), "0x")
		dev := strings.TrimPrefix(r.line(base+"/device"), "0x")
		g := GPU{Addr: printable(a), ID: ven + ":" + dev, Driver: r.linkBase(base + "/driver"), TempC: -1}
		g.Name = r.gpuName(a, ven, dev, g.Driver)
		if n, ok := r.num(base + "/mem_info_vram_total"); ok && n > 0 {
			g.VRAMMiB = n >> 20
		}
		g.Link = pcieLink(r.line(base+"/current_link_speed"), r.line(base+"/current_link_width"))
		g.LinkMax = pcieLink(r.line(base+"/max_link_speed"), r.line(base+"/max_link_width"))
		for _, h := range r.names(base + "/hwmon") {
			if t, ok := r.num(base + "/hwmon/" + h + "/temp1_input"); ok && t > 0 && t < 150000 {
				g.TempC = int(t / 1000)
				break
			}
		}
		out = append(out, g)
	}
	return out
}

func (r *Reader) gpuName(addr, ven, dev, driver string) string {
	if driver == "nvidia" {
		info := r.read("proc/driver/nvidia/gpus/" + strings.ToLower(addr) + "/information")
		for _, l := range strings.Split(info, "\n") {
			if v, ok := strings.CutPrefix(l, "Model:"); ok {
				if n := printable(v); n != "" {
					return n
				}
			}
		}
	}
	key := ven + ":" + dev
	r.mu.Lock()
	n, ok := r.ids[key]
	r.mu.Unlock()
	if !ok {
		n = r.lookupPCI(ven, dev)
		r.mu.Lock()
		r.ids[key] = n
		r.mu.Unlock()
	}
	return n
}

// lookupPCI names a PCI device from the pci.ids list the system ships (when it
// does), as "Vendor Model"; otherwise "Vendor graphics card".
func (r *Reader) lookupPCI(ven, dev string) string {
	vname, model := vendors[ven], ""
	for _, p := range []string{"usr/share/hwdata/pci.ids", "usr/share/misc/pci.ids", "usr/share/pci.ids"} {
		v, m, found := r.scanPCIIDs(p, ven, dev)
		if found {
			if vname == "" {
				vname = v
			}
			model = m
			break
		}
	}
	if i, j := strings.Index(model, "["), strings.LastIndex(model, "]"); i >= 0 && j > i {
		model = model[i+1 : j]
	}
	model = printable(model)
	switch {
	case vname == "" && model == "":
		return "Graphics card " + ven + ":" + dev
	case model == "":
		return vname + " graphics card"
	case vname == "" || strings.HasPrefix(model, vname):
		return model
	}
	return vname + " " + model
}

// scanPCIIDs finds the vendor and device names in one pci.ids file.
func (r *Reader) scanPCIIDs(path, ven, dev string) (vname, model string, found bool) {
	f, err := os.Open(r.path(path))
	if err != nil {
		return "", "", false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 256*1024)
	inVendor := false
	for sc.Scan() {
		l := sc.Text()
		if l == "" || l[0] == '#' {
			continue
		}
		if l[0] != '\t' {
			if inVendor {
				break // past the vendor's block
			}
			if id, name, ok := strings.Cut(l, "  "); ok && id == ven {
				inVendor, found, vname = true, true, shortVendor(name)
			}
			continue
		}
		if inVendor && !strings.HasPrefix(l, "\t\t") {
			if id, name, ok := strings.Cut(l[1:], "  "); ok && id == dev {
				return vname, name, true
			}
		}
	}
	return vname, "", found
}

func shortVendor(n string) string {
	n = printable(n)
	for _, suf := range []string{" Corporation", " Corp.", " Inc.", " Co., Ltd.", " [AMD/ATI]"} {
		n = strings.TrimSuffix(n, suf)
	}
	if i := strings.Index(n, "[AMD/ATI]"); i > 0 {
		n = "AMD"
	}
	return n
}

// pcieLink turns "16.0 GT/s PCIe" and "16" into "PCIe 4.0 x16".
func pcieLink(speed, width string) string {
	if speed == "" || width == "" || width == "0" {
		return ""
	}
	gt, _, _ := strings.Cut(speed, " ")
	gen := map[string]string{"2.5": "1.0", "5.0": "2.0", "8.0": "3.0", "16.0": "4.0", "32.0": "5.0", "64.0": "6.0"}[gt]
	if gen == "" {
		return ""
	}
	return "PCIe " + gen + " x" + width
}

func (r *Reader) links() []Link {
	var out []Link
	for _, n := range r.names("sys/class/net") {
		base := "sys/class/net/" + n
		if !r.exists(base + "/device") {
			continue // loopback, bridges, VM taps and other virtual links
		}
		l := Link{Name: printable(n), Kind: "Ethernet", Driver: r.linkBase(base + "/device/driver")}
		if r.exists(base + "/wireless") {
			l.Kind = "Wi-Fi"
		}
		l.Up = r.line(base+"/operstate") == "up"
		if s, ok := r.num(base + "/speed"); ok && s > 0 {
			l.Mbps = int(s)
		}
		out = append(out, l)
	}
	return out
}

// Sample reads the current usage. The processor percentage is over the time
// since the previous call; the first call measures over a short pause so it
// has a value at once.
func (r *Reader) Sample() Usage {
	u := Usage{CPU: -1, TempC: -1}
	r.cpuMu.Lock()
	busy, total, ok := cpuTicks(r.read("proc/stat"))
	if ok && !r.haveCPU {
		r.prevBusy, r.prevTotal, r.haveCPU = busy, total, true
		time.Sleep(150 * time.Millisecond)
		busy, total, ok = cpuTicks(r.read("proc/stat"))
	}
	if ok && r.haveCPU && total > r.prevTotal {
		r.lastCPU = int((busy - r.prevBusy) * 100 / (total - r.prevTotal))
		r.prevBusy, r.prevTotal = busy, total
	}
	if r.haveCPU {
		u.CPU = min(max(r.lastCPU, 0), 100)
	}
	r.cpuMu.Unlock()
	if f := strings.Fields(r.read("proc/loadavg")); len(f) >= 3 {
		for i := 0; i < 3; i++ {
			u.Load[i], _ = strconv.ParseFloat(f[i], 64)
		}
	}
	if f := strings.Fields(r.read("proc/uptime")); len(f) >= 1 {
		if s, err := strconv.ParseFloat(f[0], 64); err == nil {
			u.UptimeSec = int64(s)
		}
	}
	mem := parseKV(r.read("proc/meminfo"))
	u.MemTotalKiB, u.MemAvailKiB = mem["MemTotal"], mem["MemAvailable"]
	u.SwapTotalKiB, u.SwapFreeKiB = mem["SwapTotal"], mem["SwapFree"]
	u.TempC = r.cpuTemp()
	return u
}

// cpuTicks sums the aggregate line of /proc/stat: busy and total ticks.
func cpuTicks(stat string) (busy, total uint64, ok bool) {
	for _, l := range strings.Split(stat, "\n") {
		f := strings.Fields(l)
		if len(f) < 8 || f[0] != "cpu" {
			continue
		}
		var v [8]uint64
		for i := range v {
			n, err := strconv.ParseUint(f[i+1], 10, 64)
			if err != nil {
				return 0, 0, false
			}
			v[i] = n
		}
		idle := v[3] + v[4] // idle and iowait
		for _, n := range v {
			total += n
		}
		return total - idle, total, true
	}
	return 0, 0, false
}

func (r *Reader) cpuTemp() int {
	for _, h := range r.names("sys/class/hwmon") {
		switch r.line("sys/class/hwmon/" + h + "/name") {
		case "coretemp", "k10temp", "zenpower", "cpu_thermal":
			if t, ok := r.num("sys/class/hwmon/" + h + "/temp1_input"); ok && t > 0 && t < 150000 {
				return int(t / 1000)
			}
		}
	}
	return -1
}

// clockTicks is the kernel's tick rate for /proc/PID/stat times (USER_HZ is
// 100 on every Linux the dashboard runs on).
const clockTicks = 100

// Procs reads what the VM processes take. The result has an entry for each pid
// that could be read.
func (r *Reader) Procs(pids []int) map[int]Proc {
	out := map[int]Proc{}
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	seen := map[int]bool{}
	for _, pid := range pids {
		if pid <= 0 {
			continue
		}
		base := "proc/" + strconv.Itoa(pid)
		stat := r.read(base + "/stat")
		i := strings.LastIndex(stat, ")")
		if i < 0 {
			continue
		}
		f := strings.Fields(stat[i+1:])
		if len(f) < 13 {
			continue
		}
		ut, _ := strconv.ParseUint(f[11], 10, 64)
		st, _ := strconv.ParseUint(f[12], 10, 64)
		p := Proc{CPU: -1}
		p.VCPUs, p.MemMiB = qemuSize(r.read(base + "/cmdline"))
		p.RSSKiB = parseKV(r.read(base + "/status"))["VmRSS"]
		ticks := ut + st
		if prev, ok := r.prevProc[pid]; ok && now.After(prev.at) && ticks >= prev.ticks {
			secs := now.Sub(prev.at).Seconds()
			p.CPU = int(float64(ticks-prev.ticks) / clockTicks / secs * 100)
		}
		r.prevProc[pid] = procMark{ticks, now}
		seen[pid] = true
		out[pid] = p
	}
	for pid := range r.prevProc {
		if !seen[pid] {
			delete(r.prevProc, pid) // the VM is gone; a reused pid starts fresh
		}
	}
	return out
}

// qemuSize finds -smp and -m in a QEMU command line (NUL separated).
func qemuSize(cmdline string) (vcpus, memMiB int) {
	args := strings.Split(cmdline, "\x00")
	for i := 0; i+1 < len(args); i++ {
		switch args[i] {
		case "-smp":
			n, _, _ := strings.Cut(args[i+1], ",")
			vcpus, _ = strconv.Atoi(n)
		case "-m":
			v, _, _ := strings.Cut(args[i+1], ",")
			mult := 1
			switch {
			case strings.HasSuffix(v, "G"), strings.HasSuffix(v, "g"):
				mult, v = 1024, v[:len(v)-1]
			case strings.HasSuffix(v, "M"), strings.HasSuffix(v, "m"):
				v = v[:len(v)-1]
			}
			n, _ := strconv.Atoi(v)
			memMiB = n * mult
		}
	}
	return
}
