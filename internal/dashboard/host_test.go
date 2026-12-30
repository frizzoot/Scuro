package dashboard

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/hostinfo"
)

func hostModel() *dashModel {
	m := testModel()
	m.color = true
	m.setVMs([]helperipc.VMInfo{
		{Name: "web", PID: 41, State: helperipc.StateRunning, Image: "base", Started: 900, Channel: "secure", Owner: "agent"},
		{Name: "llm", PID: 42, State: helperipc.StateRunning, Image: "gpu", Started: 900, Owner: "agent"},
		{Name: "old", State: helperipc.StateStopped, Image: "base", Owner: "agent"},
	})
	m.host = &hostData{
		S: hostinfo.Static{
			Hostname: "alex", Machine: "Example Desktop Board", Firmware: "2204, 2021-04-01", OS: "Debian GNU/Linux 13", Kernel: "6.18.60", Arch: "amd64",
			CPU:    hostinfo.CPU{Model: "Intel Core i7-10700F @ 2.90GHz", Sockets: 1, Cores: 8, Threads: 16, MaxMHz: 4800},
			Drives: []hostinfo.Drive{{Name: "nvme0n1", Model: "Samsung SSD 980 PRO", Bytes: 1000204886016, Kind: "NVMe"}},
			Virt:   hostinfo.Virt{Extension: "VT-x", KVM: true, IOMMUGroups: 14, TPM: true},
		},
		U:     hostinfo.Usage{CPU: 23, Load: [3]float64{0.5, 0.4, 0.3}, MemTotalKiB: 64 << 20, MemAvailKiB: 40 << 20, UptimeSec: 7200, TempC: 47},
		GPUs:  []hostinfo.GPU{{Addr: "0000:01:00.0", ID: "10de:2484", Name: "NVIDIA GeForce RTX 3070", Driver: "vfio-pci", Link: "PCIe 1.0 x16", LinkMax: "PCIe 4.0 x16", TempC: -1}},
		Links: []hostinfo.Link{{Name: "enp3s0", Kind: "Ethernet", Up: true, Mbps: 1000, Driver: "r8169"}},
		Procs: map[int]hostinfo.Proc{
			41: {VCPUs: 2, MemMiB: 2048, RSSKiB: 1 << 20, CPU: 5},
			42: {VCPUs: 4, MemMiB: 8192, RSSKiB: 4 << 20, CPU: -1},
		},
		Data: hostinfo.Space{Total: 1 << 40, Free: 1 << 39}, DataOK: true,
	}
	return m
}

func TestHostScreenShowsHardware(t *testing.T) {
	m := hostModel()
	m.mode = modeHost
	m.w, m.h = 200, 30
	out := plainScreen(m)
	for _, want := range []string{
		"alex", "AVAILABLE", "SYSTEM", "PROCESSOR", "MEMORY", "GRAPHICS", "STORAGE", "NETWORK", "VIRTUALIZATION",
		"Example Desktop Board", "Intel Core i7-10700F", "8 cores, 16 threads", "up to 4.8 GHz", "47 °C",
		"NVIDIA GeForce RTX 3070", "01:00.0 (10de:2484)", "vfio-pci", "PCIe 1.0 x16 (max 4.0 x16)",
		"nvme0n1", "NVMe", "enp3s0", "Up 1 Gbps", "VT-x", "Available", "14 groups", "Present",
		"10 of 16 threads unreserved", "40.0 GiB free", "10.0 GiB for 2 VMs", "5.0 GiB in use",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Host screen lacks %q:\n%s", want, out)
		}
	}
}

func TestHostScreenFitsEveryWidth(t *testing.T) {
	for _, w := range []int{20, 40, 60, 100, 160, 240} {
		m := hostModel()
		m.mode = modeHost
		m.w, m.h = w, 14
		for i, l := range strings.Split(plainScreen(m), "\n") {
			if n := utf8.RuneCountInString(l); n > w {
				t.Errorf("width %d line %d is %d columns: %q", w, i, n, l)
			}
		}
	}
}

func TestHostScreenScrolls(t *testing.T) {
	m := hostModel()
	m.mode = modeHost
	m.w, m.h = 60, 12
	if out := plainScreen(m); strings.Contains(out, "VIRTUALIZATION") {
		t.Fatalf("the last panel cannot be on a short window yet:\n%s", out)
	}
	press(m, "\x1b[F") // End
	out := plainScreen(m)
	if !strings.Contains(out, "IOMMU") || strings.Contains(out, "AVAILABLE") {
		t.Fatalf("End shows the last lines:\n%s", out)
	}
	press(m, "\x1b[H") // Home
	if m.hostTop != 0 || !strings.Contains(plainScreen(m), "AVAILABLE") {
		t.Fatalf("Home shows the first lines, top=%d", m.hostTop)
	}
}

func TestHostScreenIsSafeAndLoads(t *testing.T) {
	m := hostModel()
	m.host.S.Machine = "Evil\x1b[2J\x1b]0;x\x07Board"
	m.host.GPUs[0].Name = "Card\x1b[31m"
	m.mode = modeHost
	m.w, m.h = 160, 30
	if out := m.render(); strings.Contains(out, "\x1b[2J") || strings.Contains(out, "\x1b]0") || strings.Contains(out, "\x07") {
		t.Fatal("a control sequence from the host reached the screen")
	}
	m.host = nil
	if out := plainScreen(m); !strings.Contains(out, "Loading") {
		t.Errorf("before the first read:\n%s", out)
	}
}

func TestHostLoadAndMachinesStrip(t *testing.T) {
	m := hostModel()
	l := m.hostLoad()
	if l.VMs != 2 || l.VCPUs != 6 || l.AllocMiB != 10240 || l.RSSMiB != 5120 || l.Unread != 0 {
		t.Fatalf("load = %+v", l)
	}
	m.w = 140
	if h := regexp.MustCompile("\x1b\\[[0-9;]*m").ReplaceAllString(m.contextLine(140), ""); !strings.Contains(h, "Host CPU 23% RAM 40.0 GiB free") {
		t.Errorf("header lacks the host strip: %q", h)
	}
	if h := m.contextLine(40); strings.Contains(h, "Host CPU") {
		t.Errorf("a narrow header must drop the strip: %q", h)
	}
	m.mode = modeNet
	if h := m.contextLine(140); strings.Contains(h, "Host CPU") {
		t.Errorf("the strip belongs to Machines only: %q", h)
	}
	// A running VM whose process cannot be read is counted apart.
	delete(m.host.Procs, 42)
	if l := m.hostLoad(); l.VMs != 1 || l.Unread != 1 {
		t.Errorf("unread VM: %+v", l)
	}
}

func TestMachinesShowsVMResources(t *testing.T) {
	m := hostModel()
	m.w, m.h = 140, 30
	out := plainScreen(m)
	for _, want := range []string{"Resources", "vCPUs 2", "Memory 2.0G", "Resident 1.0G", "5% of a core"} {
		if !strings.Contains(out, want) {
			t.Errorf("Machines lacks %q:\n%s", want, out)
		}
	}
	m.mode = modeInfo
	m.infoVM = "web"
	if out := plainScreen(m); !strings.Contains(out, "Host Use") || !strings.Contains(out, "1.0G resident, 5% of a core") {
		t.Errorf("details lack the host use:\n%s", out)
	}
}

func TestStorageDrivesAndNetworkInterfaces(t *testing.T) {
	m := storageModel()
	m.host = hostModel().host
	m.w, m.h = 140, 20
	m.stSec = stDrives
	out := plainScreen(m)
	for _, want := range []string{"1 drive", "DRIVE", "nvme0n1", "931.5 GiB", "NVMe", "Samsung SSD 980 PRO", "Free for images and disks: 512.0 GiB of 1.0 TiB"} {
		if !strings.Contains(out, want) {
			t.Errorf("Drives lacks %q:\n%s", want, out)
		}
	}
	m.stSec = stGPUs
	m.stor.Cards[0].Addr = "0000:01:00.0"
	if out := plainScreen(m); !strings.Contains(out, "NVIDIA GeForce RTX 3070") || !strings.Contains(out, "PCIe 1.0 x16") {
		t.Errorf("GPUs lack the model and link:\n%s", out)
	}

	n := netModel()
	n.host = m.host
	n.w, n.h = 140, 20
	n.netSec = secLinks
	out = plainScreen(n)
	for _, want := range []string{"1 interface", "INTERFACE", "enp3s0", "Ethernet", "Up", "1 Gbps", "r8169"} {
		if !strings.Contains(out, want) {
			t.Errorf("Interfaces lacks %q:\n%s", want, out)
		}
	}
}

func TestHostActionAsksForRunningVMs(t *testing.T) {
	m := hostModel()
	a := m.hostAction()
	if a.Req.Op != opHost || !a.Local || strings.Join(a.Argv, ",") != "41,42" {
		t.Fatalf("action = %+v", a)
	}
	if !readOnlyOps[opHost] {
		t.Fatal("reading the host must work in read-only mode")
	}
}

// Doctor shows the selected check in full, with what to do about it.
func TestDoctorDetail(t *testing.T) {
	m := testModel()
	m.w, m.h = 80, 24
	m.doctor = []app.DoctorFinding{{Level: "Warning", Message: "No IOMMU groups found; GPU passthrough is unavailable and nothing can be handed over", Hint: "Enable VT-d in the firmware"}}
	press(m, "6")
	m.mode, m.viewSec = modeView, viewDoctor
	out := strings.Join(strings.Fields(plainScreen(m)), " ")
	if !strings.Contains(out, "nothing can be handed over. Enable VT-d in the firmware") {
		t.Errorf("no detail under the table:\n%s", plainScreen(m))
	}
	if got := hintAction("Load the module: sudo modprobe vhost_vsock"); got != "Load the module" {
		t.Errorf("hintAction: %q", got)
	}
	if got := hintAction("sudo apt install nftables"); got != "" {
		t.Errorf("a bare command is not an action: %q", got)
	}
	m.doctor = []app.DoctorFinding{{Level: "Warning", Message: "No IOMMU groups", Hint: "Enable VT-d"}}
	if out := plainScreen(m); !strings.Contains(out, "Enable VT-d") {
		t.Errorf("short recovery hint missing:\n%s", out)
	}
}

// A8: without the VM list, what VMs reserve is unknown, never zero, and
// free memory, measured on its own, still shows. A process that could not
// be read makes the reservation a bound.
func TestHostScreenWithoutTheVMList(t *testing.T) {
	m := hostModel()
	m.mode = modeHost
	m.w, m.h = 200, 30
	m.listErr = "Cannot reach the daemon: no such file"
	out := plainScreen(m)
	for _, want := range []string{"Unknown of 16 threads", "40.0 GiB free", "Unknown. The VM list cannot be read"} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "unreserved") || strings.Contains(out, "for 0 VMs") || strings.Contains(out, "0 B in use") {
		t.Errorf("an unread list reads as free capacity:\n%s", out)
	}
	// The whole screen at a common wide size: no panel shows the VMs'
	// memory as zero.
	m.w, m.h = 120, 38
	if out := plainScreen(m); strings.Contains(out, "0 B in use") || !regexp.MustCompile(`VMs +Unknown`).MatchString(out) {
		t.Errorf("VM memory without the VM list at 120x38:\n%s", out)
	}
	m = hostModel()
	m.mode = modeHost
	m.w, m.h = 200, 30
	delete(m.host.Procs, 42)
	if out := plainScreen(m); !strings.Contains(out, "At most 14 of 16 threads unreserved") || !strings.Contains(out, "At least 2.0 GiB for 1 VM") || !strings.Contains(out, "At least ") || !regexp.MustCompile(`VMs +At least`).MatchString(out) {
		t.Errorf("an unread process:\n%s", out)
	}
}

// A8: a storage list that could not be read has no count of zero, and the
// header says when the VM list is not current.
func TestCountsWhenReadsFail(t *testing.T) {
	m := testModel()
	m.stErr = "Cannot read the storage: no daemon"
	if got := m.storageCount(); got != "Count unknown" {
		t.Errorf("storage count before any read: %q", got)
	}
	m.setStorage(&app.StorageData{Images: []helperipc.ImageInfo{{Name: "base"}}})
	m.stErr = "Cannot read the storage: no daemon"
	if got := m.storageCount(); got != "1 image, last known" {
		t.Errorf("storage count after a failed read: %q", got)
	}
	m = &dashModel{w: 100, h: 20}
	m.listErr = "Cannot reach the daemon"
	if line := strings.Split(plainRender(m), "\n")[0]; strings.Contains(line, "Refreshed") || !strings.Contains(line, "Not Read") {
		t.Errorf("header without a VM list: %q", line)
	}
}

func TestHostLimitsOverviewAndInventory(t *testing.T) {
	// Direct OpLimits reader handles success and failure without stale fallback.
	beOK := func(req helperipc.Request) (*helperipc.Response, error) {
		if req.Op != helperipc.OpLimits {
			t.Fatalf("unexpected op %q", req.Op)
		}
		return &helperipc.Response{Limits: &helperipc.HostLimits{
			VCPULimit: 16, MemoryMiBLimit: 32768,
			VCPUsAllocated: 6, MemoryMiBAllocated: 12288, VMs: 2,
		}}, nil
	}
	lim, limErr := readHostLimits(beOK)
	if limErr != "" || lim == nil || lim.VCPULimit != 16 || lim.MemoryMiBAllocated != 12288 {
		t.Fatalf("readHostLimits ok = (%+v, %q)", lim, limErr)
	}
	if l2, e2 := readHostLimits(func(helperipc.Request) (*helperipc.Response, error) {
		return nil, errors.New("daemon unreachable")
	}); l2 != nil || e2 != "Unavailable" {
		t.Fatalf("readHostLimits err = (%+v, %q), want (nil, Unavailable)", l2, e2)
	}

	// Host › Overview shows configured limits even before Home (m.rep) has loaded.
	m := hostModel()
	m.mode = modeHost
	m.rep = nil
	m.w, m.h = 120, 38
	m.host.Limits = lim
	out := plainScreen(m)
	for _, want := range []string{"Allocated CPU", "6 of 16 vCPUs", "Allocated Mem", "12 GiB of 32 GiB"} {
		if !strings.Contains(out, want) {
			t.Errorf("Host › Overview with limits missing %q:\n%s", want, out)
		}
	}

	// Zero limits render as "No limit".
	m.host.Limits = &helperipc.HostLimits{VCPUsAllocated: 4, MemoryMiBAllocated: 4096}
	out = plainScreen(m)
	for _, want := range []string{"4 vCPUs · No limit", "4 GiB · No limit"} {
		if !strings.Contains(out, want) {
			t.Errorf("Host › Overview with zero limits missing %q:\n%s", want, out)
		}
	}

	// Failed limits refresh renders as Unavailable (never reuses stale limits).
	m.host.Limits = nil
	m.host.LimitsErr = "Unavailable"
	out = plainScreen(m)
	if !strings.Contains(out, "Allocated") || !strings.Contains(out, "Unavailable") {
		t.Errorf("Host › Overview with failed limits missing Unavailable:\n%s", out)
	}

	// Home › Inventory shows host-wide limits even when a project scope is active.
	m.mode = modeInventory
	m.homeIndexRead = true
	m.homeIndex = []app.ProjectResult{{Path: "/tmp/proj.json", Name: "Demo"}}
	m.scope = homeScope{path: "/tmp/proj.json", name: "Demo"}
	m.rep = &app.ReportData{
		Limits: &helperipc.HostLimits{VCPULimit: 16, MemoryMiBLimit: 32768, VCPUsAllocated: 6, MemoryMiBAllocated: 12288},
	}
	inv := plainScreen(m)
	if !strings.Contains(inv, "Host limits (Allocated): 6 of 16 vCPUs · 12 GiB of 32 GiB") {
		t.Errorf("Home › Inventory missing host-wide limits line:\n%s", inv)
	}
}
