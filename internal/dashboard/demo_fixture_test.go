package dashboard

// The sample host of the website's dashboard demo (demo_test.go). Every
// answer the dashboard asks for comes from here: no daemon, no files outside
// a temporary home directory, no reads of the real host.

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/buildinfo"
	"scuro/internal/credential"
	"scuro/internal/doctor"
	"scuro/internal/firewall"
	"scuro/internal/helperipc"
	"scuro/internal/hostinfo"
	"scuro/internal/peer"
	"scuro/internal/router"
)

// demoNow is the time on the demo host's clock.
var demoNow = time.Date(2026, 12, 1, 14, 30, 0, 0, time.UTC)

func demoAgo(d time.Duration) int64 { return demoNow.Add(-d).Unix() }

func demoStats(cpu int, used, total int64) *helperipc.VMStats {
	ready := true
	return &helperipc.VMStats{ExecReady: &ready, CPUPercent: cpu, MemUsedMiB: used, MemTotalMiB: total, NetCheck: "isolated"}
}

// demoVM is one sample VM: what the list shows, its details and its policy.
type demoVM struct {
	info   helperipc.VMInfo
	detail helperipc.VMDetail
	policy string
	logs   string
}

func demoSecure(v *helperipc.VMInfo) {
	v.Channel, v.ChannelKeyExchange = "secure", "X25519MLKEM768"
	v.Scratch, v.TPM, v.EndToEnd = helperipc.ScratchEncrypted, helperipc.TPMMeasured, helperipc.EndToEndOn
	v.Owner = "demo"
	v.Kernel, v.Release = "6.18.71-scuro-cpu", 3
}

var demoDetailSecurity = helperipc.VMDetail{
	SecureChannel: "required", EndToEnd: "default", ScratchEnc: "required", VaultSeal: "default",
	BootTPM: "required", VRAMWipe: "default", Rollback: "required",
}

func demoDetail(d helperipc.VMDetail) helperipc.VMDetail {
	if d.Live {
		d.ConnRate, d.PolicyHash = "20/s burst 40", "sha256:5e0c1d9a"
	}
	s := demoDetailSecurity
	d.SecureChannel, d.EndToEnd, d.ScratchEnc, d.VaultSeal = s.SecureChannel, s.EndToEnd, s.ScratchEnc, s.VaultSeal
	d.BootTPM, d.VRAMWipe, d.Rollback = s.BootTPM, s.VRAMWipe, s.Rollback
	return d
}

func demoVMs() []demoVM {
	vms := []demoVM{
		{
			info: helperipc.VMInfo{Name: "analysis", Label: "Reports", State: helperipc.StateRunning, Health: helperipc.HealthOK,
				Image: "workbench", CID: 3, PID: 4101, Started: demoAgo(2*time.Hour + 14*time.Minute), Inspect: helperipc.InspectBoth,
				Stats: demoStats(12, 640, 2048), Spec: &helperipc.VMSpec{VCPUs: 2, MemoryMiB: 2048, ScratchMiB: 8192, VaultMiB: 4096, Egress: 3, Routes: 1}},
			detail: helperipc.VMDetail{Label: "Reports", Live: true, VCPUs: 2, MemoryMiB: 2048, ScratchMiB: 8192, VaultMiB: 4096, Tier: "native",
				Egress:  []string{"github.com:443", "pypi.org:443 (read-only)", "host.scuro:11434"},
				Routes:  []string{"llm-service:8080"},
				Secrets: []string{"github-token -> api.github.com via Authorization"},
				Budget:  []string{"Upload 1.2 of 5 GiB"}, BudgetState: "ok", BudgetResets: "Midnight UTC",
				Denied: []helperipc.DeniedInfo{
					{At: demoAgo(4 * time.Minute), Kind: "egress", Dest: "cdn.example.net:443", Reason: "Not allowed by the policy"},
					{At: demoAgo(18 * time.Minute), Kind: "egress", Dest: "github.com:22", Reason: "Not allowed by the policy"},
				}},
			policy: `{"version": 1, "name": "analysis",
  "image": {"name": "workbench", "min_tier": "native"},
  "resources": {"vcpus": 2, "memory_mib": 2048, "vault_mib": 4096, "scratch_mib": 8192},
  "gpu": {"mode": "none"},
  "network": {"routes": [{"to": "llm-service", "port": 8080}],
    "egress": [{"host": "github.com", "ports": [443], "access": "full"}, {"host": "pypi.org", "ports": [443], "access": "read_only"}],
    "host_services": [{"port": 11434}]}}`,
			logs: "[  OK  ] Reached target Scuro Agent.\nscuro-agent: secure channel up\nscuro-agent: scratch disk encrypted\nscuro-agent: health ok\nworkbench: session started in /work\n",
		},
		{
			info: helperipc.VMInfo{Name: "llm-service", Label: "LLM", State: helperipc.StateRunning, Health: helperipc.HealthOK,
				Image: "llm-gpu", CID: 4, PID: 4102, GPUs: []string{"0000:01:00.0"}, Started: demoAgo(5*time.Hour + 2*time.Minute),
				Stats: demoStats(78, 21800, 24576), Spec: &helperipc.VMSpec{VCPUs: 8, MemoryMiB: 24576, ScratchMiB: 16384}},
			detail: helperipc.VMDetail{Label: "LLM", Live: true, VCPUs: 8, MemoryMiB: 24576, ScratchMiB: 16384, Tier: "native",
				GPUMode: "passthrough", GPUDevices: []string{"0000:01:00.0"}, Volumes: []string{"models -> /models"},
				Listen: []string{"8080 <- analysis,web-preview,notebook,host"}},
			policy: `{"version": 1, "name": "llm-service",
  "image": {"name": "llm-gpu", "min_tier": "native"},
  "resources": {"vcpus": 8, "memory_mib": 24576, "scratch_mib": 16384},
  "boot": {"kernel": "gpu"},
  "gpu": {"mode": "vfio", "card": "auto", "driver": "auto"},
  "network": {"listen": [{"port": 8080, "from": ["analysis", "web-preview", "notebook", "host"]}]}}`,
			logs: "[  OK  ] Reached target Scuro Agent.\nscuro-agent: GPU 01:00.0 ready, memory wiped\nscuro-agent: model volume /models mounted read-only\nllama-server: listening on 0.0.0.0:8080\n",
		},
		{
			info: helperipc.VMInfo{Name: "web-preview", State: helperipc.StateRunning, Health: helperipc.HealthOK, Image: "debian",
				CID: 5, PID: 4103, Started: demoAgo(44 * time.Minute), Inspect: helperipc.InspectReadOnly,
				Stats: demoStats(6, 230, 1024), Spec: &helperipc.VMSpec{VCPUs: 2, MemoryMiB: 1024, ScratchMiB: 4096, Egress: 1, Routes: 2}},
			detail: helperipc.VMDetail{Live: true, VCPUs: 2, MemoryMiB: 1024, ScratchMiB: 4096, Tier: "native",
				Egress: []string{"pypi.org:443 (read-only)"}, Routes: []string{"llm-service:8080", "old-db:5432"},
				Denied: []helperipc.DeniedInfo{{At: demoAgo(11 * time.Minute), Kind: "egress", Dest: "registry.npmjs.org:443", Reason: "Not allowed by the policy"}}},
			policy: `{"version": 1, "name": "web-preview",
  "image": {"name": "debian", "min_tier": "native"},
  "resources": {"vcpus": 2, "memory_mib": 1024, "scratch_mib": 4096},
  "gpu": {"mode": "none"},
  "network": {"routes": [{"to": "llm-service", "port": 8080}, {"to": "old-db", "port": 5432}],
    "egress": [{"host": "pypi.org", "ports": [443], "access": "read_only"}]}}`,
			logs: "[  OK  ] Reached target Scuro Agent.\nscuro-agent: secure channel up\npreview: serving on :3000\n",
		},
		{
			info: helperipc.VMInfo{Name: "ci-runner", State: helperipc.StatePaused, Image: "debian", CID: 6, PID: 4104,
				Started: demoAgo(8*time.Hour + 30*time.Minute), Spec: &helperipc.VMSpec{VCPUs: 4, MemoryMiB: 4096, ScratchMiB: 16384, Egress: 1, Routes: 1}},
			detail: helperipc.VMDetail{Live: true, VCPUs: 4, MemoryMiB: 4096, ScratchMiB: 16384, Tier: "native",
				Egress: []string{"github.com:443 (read-only)"}, Routes: []string{"analysis:22"}},
			policy: `{"version": 1, "name": "ci-runner",
  "image": {"name": "debian", "min_tier": "native"},
  "resources": {"vcpus": 4, "memory_mib": 4096, "scratch_mib": 16384},
  "gpu": {"mode": "none"},
  "network": {"routes": [{"to": "analysis", "port": 22}],
    "egress": [{"host": "github.com", "ports": [443], "access": "read_only"}]}}`,
			logs: "[  OK  ] Reached target Scuro Agent.\nrunner: waiting for jobs\n",
		},
		{
			info: helperipc.VMInfo{Name: "notebook", State: helperipc.StateRunning, Health: helperipc.HealthOK, Image: "workbench",
				CID: 7, PID: 4105, Started: demoAgo(13*time.Hour + 50*time.Minute), Inspect: helperipc.InspectBoth,
				Stats: demoStats(18, 3100, 8192), Spec: &helperipc.VMSpec{VCPUs: 4, MemoryMiB: 8192, ScratchMiB: 16384, Egress: 2, Routes: 1}},
			detail: helperipc.VMDetail{Live: true, VCPUs: 4, MemoryMiB: 8192, ScratchMiB: 16384, Tier: "native",
				Egress: []string{"pypi.org:443 (read-only)", "huggingface.co:443 (read-only)"}, Routes: []string{"llm-service:8080"},
				Secrets: []string{"hf-token -> huggingface.co via Authorization"}},
			policy: `{"version": 1, "name": "notebook",
  "image": {"name": "workbench", "min_tier": "native"},
  "resources": {"vcpus": 4, "memory_mib": 8192, "scratch_mib": 16384},
  "gpu": {"mode": "none"},
  "network": {"routes": [{"to": "llm-service", "port": 8080}],
    "egress": [{"host": "pypi.org", "ports": [443], "access": "read_only"}, {"host": "huggingface.co", "ports": [443], "access": "read_only"}]}}`,
			logs: "[  OK  ] Reached target Scuro Agent.\nscuro-agent: secure channel up\njupyter: server running on :8888\n",
		},
		{
			info: helperipc.VMInfo{Name: "nightly", State: helperipc.StateStopped, Image: "debian",
				Spec: &helperipc.VMSpec{VCPUs: 8, MemoryMiB: 8192, ScratchMiB: 32768, Egress: 1}},
			detail: helperipc.VMDetail{VCPUs: 8, MemoryMiB: 8192, ScratchMiB: 32768, Tier: "native", Egress: []string{"github.com:443 (read-only)"}},
			policy: `{"version": 1, "name": "nightly",
  "image": {"name": "debian", "min_tier": "native"},
  "resources": {"vcpus": 8, "memory_mib": 8192, "scratch_mib": 32768},
  "gpu": {"mode": "none"},
  "network": {"egress": [{"host": "github.com", "ports": [443], "access": "read_only"}]}}`,
			logs: "build: 412 tests passed\nscuro-agent: shutting down cleanly\n",
		},
		{
			info: helperipc.VMInfo{Name: "sandbox-3", State: helperipc.StateStopped, Image: "workbench",
				Spec: &helperipc.VMSpec{VCPUs: 2, MemoryMiB: 2048, ScratchMiB: 8192, Routes: 1}},
			detail: helperipc.VMDetail{VCPUs: 2, MemoryMiB: 2048, ScratchMiB: 8192, Tier: "native", Routes: []string{"llm-service:8080"}},
			policy: `{"version": 1, "name": "sandbox-3",
  "image": {"name": "workbench", "min_tier": "native"},
  "resources": {"vcpus": 2, "memory_mib": 2048, "scratch_mib": 8192},
  "gpu": {"mode": "none"},
  "network": {"routes": [{"to": "llm-service", "port": 8080}]}}`,
			logs: "scuro-agent: shutting down cleanly\n",
		},
	}
	for i := range vms {
		v := &vms[i]
		if v.info.State != helperipc.StateStopped {
			v.info.Instance = "demo-" + v.info.Name
			demoSecure(&v.info)
		} else {
			v.info.Owner = "demo"
		}
		if v.info.Name == "llm-service" {
			v.info.Kernel = "6.18.71-scuro-gpu"
		}
		v.info.Definition = "def-" + v.info.Name
		v.detail = demoDetail(v.detail)
	}
	return vms
}

// demoNet is what the router reports: each VM's routes and listeners.
func demoNet(vms []demoVM) []helperipc.VMNet {
	var out []helperipc.VMNet
	for _, v := range vms {
		n := helperipc.VMNet{Name: v.info.Name, Running: v.info.State == helperipc.StateRunning, Owner: "demo", E2E: true}
		switch v.info.Name {
		case "analysis":
			n.Routes, n.HostPorts = []helperipc.NetRoute{{To: "llm-service", Port: 8080}}, []int{11434}
		case "llm-service":
			n.Listen = []helperipc.NetListen{{Port: 8080, From: []string{"analysis", "web-preview", "notebook", "host"}}}
		case "web-preview":
			n.Routes = []helperipc.NetRoute{{To: "llm-service", Port: 8080}, {To: "old-db", Port: 5432}}
		case "ci-runner":
			n.Routes = []helperipc.NetRoute{{To: "analysis", Port: 22}}
		case "notebook":
			n.Routes, n.Internal = []helperipc.NetRoute{{To: "llm-service", Port: 8080}}, []string{"10.0.40.0/24"}
		case "sandbox-3":
			n.Routes = []helperipc.NetRoute{{To: "llm-service", Port: 8080}}
		}
		out = append(out, n)
	}
	return out
}

func demoImages() []helperipc.ImageInfo {
	return []helperipc.ImageInfo{
		{Name: "debian", Tier: "native", Release: 4, Boot: "uki", Owner: "system", Bytes: 912 << 20, NeedsVault: true, NeedsScratch: true, NeedsLogin: true,
			NeedsSources: []string{"deb.debian.org"}},
		{Name: "workbench", Tier: "native", Release: 3, Boot: "uki", Owner: "demo", Bytes: 1460 << 20, NeedsScratch: true},
		{Name: "llm-gpu", Tier: "native", Release: 7, Boot: "uki", Owner: "demo", Bytes: 2210 << 20, NeedsScratch: true},
		{Name: "old-tools", Tier: "native", Release: 1, Boot: "uki", Owner: "demo", Bytes: 640 << 20, Error: "signed by a key this host does not trust"},
	}
}

func demoKernels() ([]app.KernelInfo, []app.ImageKernel) {
	k := []app.KernelInfo{
		{Kind: "cpu", Label: "managed", Release: 3, KeyID: "9d482677a4f0d8a1", Version: "6.18.71-scuro-cpu", Path: "/var/lib/scuro/kernels/vmlinuz-cpu", Built: demoAgo(9 * 24 * time.Hour)},
		{Kind: "gpu", Label: "managed", Release: 3, KeyID: "9d482677a4f0d8a1", Version: "6.18.71-scuro-gpu", Path: "/var/lib/scuro/kernels/vmlinuz-gpu", Built: demoAgo(9 * 24 * time.Hour)},
	}
	ik := []app.ImageKernel{
		{Image: "debian", Version: "6.18.71-scuro-cpu", State: "current", Kind: "cpu"},
		{Image: "workbench", Version: "6.18.58-scuro-cpu", State: "older", Kind: "cpu"},
		{Image: "llm-gpu", Version: "6.18.71-scuro-gpu", State: "current", Kind: "gpu"},
	}
	return k, ik
}

func demoVaults() []helperipc.VaultInfo {
	return []helperipc.VaultInfo{
		{Name: "analysis", MiB: 4096, Mode: helperipc.VaultSealed, OwnerUID: 1000, InUse: true, UsedMiB: 1310, TotalMiB: 4096},
		{Name: "notes-old", MiB: 2048, Mode: helperipc.VaultSealed, OwnerUID: 1000},
	}
}

func demoDisks() []helperipc.DiskInfo {
	return []helperipc.DiskInfo{{Name: "legacy-win", Image: "legacy-win", Bytes: 64 << 30, OwnerUID: 1000, Created: demoAgo(40 * 24 * time.Hour)}}
}

func demoCards() []helperipc.GPUCard {
	return []helperipc.GPUCard{{Addr: "0000:01:00.0", ID: "10de:2484", Group: 1, Driver: "vfio-pci", State: helperipc.CardHeld, Holder: "llm-service",
		Others: []string{"0000:01:00.1"}}}
}

func demoSecrets() []helperipc.TypedSecretInfo {
	return []helperipc.TypedSecretInfo{
		{SecretInfo: helperipc.SecretInfo{Name: "github-token", OwnerUID: 1000, Bytes: 40, Set: demoAgo(20 * 24 * time.Hour), Sealed: true, UsedBy: []string{"analysis"}},
			Type: credential.APIKey, Schema: 1, Revision: 2, Fields: []string{"key"}},
		{SecretInfo: helperipc.SecretInfo{Name: "hf-token", OwnerUID: 1000, Bytes: 37, Set: demoAgo(6 * 24 * time.Hour), Sealed: true, UsedBy: []string{"notebook"}},
			Type: credential.APIKey, Schema: 1, Revision: 1, Fields: []string{"key"}},
	}
}

func demoForwards() []app.ForwardRow {
	needs := true
	return []app.ForwardRow{{NeedsKey: &needs, Unit: "scuro-forward-llm-service-8080", Name: "llm-service", Port: "8080", State: "active", Listen: "127.0.0.1:8080",
		Key: "~/.config/scuro/forward-llm-service-8080.key"}}
}

func demoFirewall() *firewall.Settings {
	return &firewall.Settings{RouterUID: 990, VMUIDFirst: 100000, VMUIDLast: 165535, Internal: []string{"10.0.0.0/8"}, HostPorts: []int{11434, 9100}}
}

func demoPeers() []peer.Peer {
	return []peer.Peer{{Name: "lab-2", Address: "ssh://admin@192.0.2.21", Fingerprint: "4f1c9a0e7d2b6c3158e0a4d9b27f61c08e5d3a9f14b72c6e0d8a5f3b19c4e7a2", PairedAt: demoNow.Add(-30 * 24 * time.Hour)}}
}

func demoHostData(vms []demoVM) *hostData {
	h := &hostData{
		S: hostinfo.Static{Hostname: "workstation", Machine: "Example Systems Z490", Firmware: "1.4.2 (2026-05-10)", OS: "Debian GNU/Linux 13 (trixie)",
			Kernel: "6.12.48-amd64", Arch: "x86_64", CPU: hostinfo.CPU{Model: "Intel Core i7-10700F", Sockets: 1, Cores: 8, Threads: 16, MaxMHz: 4800},
			MemKiB: 64 << 20, Drives: []hostinfo.Drive{{Name: "nvme0n1", Model: "Example NVMe 2TB", Bytes: 2 << 40, Kind: "NVMe"}, {Name: "sda", Model: "Example SSD 1TB", Bytes: 1 << 40, Kind: "SSD"}},
			Virt: hostinfo.Virt{Extension: "VT-x", KVM: true, IOMMUGroups: 18, TPM: true}},
		U: hostinfo.Usage{CPU: 44, Load: [3]float64{3.1, 2.8, 2.5}, MemTotalKiB: 64 << 20, MemAvailKiB: 29 << 20, SwapTotalKiB: 8 << 20, SwapFreeKiB: 8 << 20,
			UptimeSec: 6*86400 + 4*3600 + 1210, TempC: 61},
		GPUs:   []hostinfo.GPU{{Addr: "0000:01:00.0", ID: "10de:2484", Name: "NVIDIA GeForce RTX 3070", Driver: "vfio-pci", VRAMMiB: 8192, Link: "PCIe 3.0 x16", LinkMax: "PCIe 4.0 x16", TempC: 54}},
		Links:  []hostinfo.Link{{Name: "enp3s0", Kind: "Ethernet", Up: true, Mbps: 2500, Driver: "igc"}, {Name: "wlp4s0", Kind: "Wi-Fi", Up: false, Driver: "iwlwifi"}},
		Procs:  map[int]hostinfo.Proc{},
		Data:   hostinfo.Space{Total: 2 << 40, Free: 1300 << 30},
		DataOK: true,
	}
	lim := &helperipc.HostLimits{}
	for _, v := range vms {
		if v.info.PID > 0 {
			lim.VMs++
			lim.VCPUsAllocated += v.detail.VCPUs
			lim.MemoryMiBAllocated += v.detail.MemoryMiB
		}
		if v.info.PID > 0 && v.info.Stats != nil {
			h.Procs[v.info.PID] = hostinfo.Proc{VCPUs: v.detail.VCPUs, MemMiB: v.detail.MemoryMiB, RSSKiB: uint64(v.info.Stats.MemUsedMiB) << 10, CPU: v.info.Stats.CPUPercent * v.detail.VCPUs}
		} else if v.info.PID > 0 {
			h.Procs[v.info.PID] = hostinfo.Proc{VCPUs: v.detail.VCPUs, MemMiB: v.detail.MemoryMiB, RSSKiB: 1900 << 10}
		}
	}
	h.Limits = lim
	return h
}

// demoDoctor is what the checks of scuro doctor find on the demo host, as the
// Doctor section shows them.
func demoDoctor() []app.DoctorFinding {
	ok := func(g doctor.Group, msg string) doctor.Result {
		return doctor.Result{Level: doctor.OK, Msg: msg, Group: g}
	}
	return doctorFindings([]doctor.Result{
		ok(doctor.Required, "/dev/kvm"),
		ok(doctor.Required, "systemd"),
		ok(doctor.Required, "cgroup v2"),
		ok(doctor.Required, "vhost_vsock"),
		ok(doctor.Required, "qemu-system-x86_64: /usr/bin/qemu-system-x86_64"),
		ok(doctor.Required, "nft: /usr/sbin/nft"),
		ok(doctor.Required, "swtpm: /usr/bin/swtpm"),
		ok(doctor.Required, "DNS resolver configured"),
		ok(doctor.ImageBuilds, "image tools: mkosi systemd-repart veritysetup"),
		ok(doctor.ImageBuilds, "CPU guest kernel: 6.18.71-scuro-cpu, signed"),
		ok(doctor.Optional, "IOMMU active"),
		ok(doctor.Optional, "GPU guest kernel: 6.18.71-scuro-gpu, signed"),
		{Level: doctor.Warn, Msg: "No OVMF firmware found. Imported VMs that use UEFI cannot start", Group: doctor.Optional},
	})
}

// demoHome writes the files a demo needs in a temporary home: the policy
// files that Access lists and the two projects that Home checks.
func demoHome(t *testing.T, vms []demoVM) string {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("SCURO_POLICY_PATH", "")
	// The host's own policy files stay out of the demo.
	sys := app.SystemPolicyDir
	app.SystemPolicyDir = filepath.Join(home, "no-system-policies")
	t.Cleanup(func() { app.SystemPolicyDir = sys })
	pol := filepath.Join(home, ".config", "scuro", "policies")
	write := func(path, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range vms {
		if v.info.Name == "nightly" || v.info.Name == "ci-runner" || v.info.Name == "notebook" {
			continue
		}
		write(filepath.Join(pol, v.info.Name+".json"), v.policy+"\n")
	}
	write(filepath.Join(pol, "experiment.json"), `{"version": 1, "name": "experiment", "resources": {"vcpus": 2, "memory_mib": 2048}, "network": {"egress": [{"host": "example.com", "ports": [443]}]}}`+"\n")
	projects := filepath.Join(home, ".config", "scuro", "projects")
	write(filepath.Join(projects, "demo-pass", app.ProjectFile), `{
  "version": 1,
  "members": [{"name": "analysis"}, {"name": "llm-service"}, {"name": "notebook"}],
  "routes": [{"from": "analysis", "to": "llm-service", "port": 8080}, {"from": "notebook", "to": "llm-service", "port": 8080},
    {"from": "web-preview", "to": "llm-service", "port": 8080}],
  "host_exec": []
}
`)
	write(filepath.Join(projects, "demo-fail", app.ProjectFile), `{
  "version": 1,
  "members": [{"name": "web-preview"}, {"name": "ci-runner"}, {"name": "nightly"}],
  "routes": [{"from": "web-preview", "to": "llm-service", "port": 8080}, {"from": "web-preview", "to": "old-db", "port": 5432}],
  "host_exec": []
}
`)
	return home
}

// demoActivity is what a demo VM did with sites outside.
func demoActivity(name string) *helperipc.NetActivity {
	row := func(host string, port int, code router.Cause, n uint64, ago time.Duration, can bool) helperipc.NetActivityRow {
		return helperipc.NetActivityRow{Host: host, Port: port, Kind: string(code.Kind()), Code: string(code), Count: n,
			FirstSeen: demoNow.Add(-2 * ago), LastSeen: demoNow.Add(-ago), CanAllowRead: can}
	}
	a := &helperipc.NetActivity{Instance: "demo-" + name, Since: demoNow.Add(-2 * time.Hour)}
	switch name {
	case "analysis":
		a.Entries = []helperipc.NetActivityRow{
			row("github.com", 443, router.Opened, 41, 2*time.Minute, false),
			row("cdn.example.net", 443, router.NoRule, 3, 4*time.Minute, true),
			row("pypi.org", 443, router.Opened, 18, 7*time.Minute, false),
			row("github.com", 22, router.PortNotInRule, 1, 18*time.Minute, false)}
	case "web-preview":
		a.Entries = []helperipc.NetActivityRow{
			row("registry.npmjs.org", 443, router.NoRule, 6, 11*time.Minute, true),
			row("pypi.org", 443, router.Opened, 9, 12*time.Minute, false)}
	}
	return a
}

// demoLive is what the status stream says of a demo VM.
func demoLive(v demoVM) liveStatus {
	disk := func(mib int) (used, total int64) { return int64(mib) * 18 / 100, int64(mib) }
	r := helperipc.WatchRecord{Record: helperipc.WatchSnapshot, Name: v.info.Name, Instance: v.info.Instance,
		VM: &helperipc.WatchVM{Label: v.info.Label, State: v.info.State, Health: v.info.Health, Started: time.Unix(v.info.Started, 0)},
		Resources: &helperipc.WatchResources{Reason: helperipc.WatchPaused, Allocated: helperipc.WatchAllocated{VCPUs: v.detail.VCPUs,
			MemoryMiB: v.detail.MemoryMiB, ScratchMiB: v.detail.ScratchMiB, VaultMiB: v.detail.VaultMiB}},
		Network:  &helperipc.WatchNetwork{NetActivity: *demoActivity(v.info.Name), Refused: v.detail.Denied},
		Budget:   &helperipc.WatchBudget{},
		Controls: &helperipc.WatchControls{},
	}
	if s := v.info.Stats; s != nil {
		r.Resources.Reason = ""
		u := &helperipc.WatchUsed{SampledAt: demoNow, CPUPercent: &s.CPUPercent, MemoryMiB: s.MemUsedMiB, MemoryTotalMiB: s.MemTotalMiB}
		u.ScratchMiB, u.ScratchTotalMiB = disk(v.detail.ScratchMiB)
		u.VaultMiB, u.VaultTotalMiB = disk(v.detail.VaultMiB)
		r.Resources.Used = u
	}
	if v.info.Name == "analysis" {
		used, midnight := uint64(1229)<<20, demoNow.Truncate(24*time.Hour).Add(24*time.Hour)
		*r.Budget = helperipc.WatchBudget{Limited: true, State: "ok", Period: "day", ResetsAt: &midnight,
			Counters: []helperipc.WatchCounter{{Scope: "vm", Direction: "upload", UsedBytes: &used, LimitBytes: 5 << 30}}}
	}
	return liveStatus{phase: liveOn, rec: r, at: demoNow}
}

// demoBackend answers the daemon's requests for the demo host.
func demoBackend(vms []demoVM) app.Backend {
	return func(req helperipc.Request) (*helperipc.Response, error) {
		find := func(name string) (demoVM, bool) {
			i := slices.IndexFunc(vms, func(v demoVM) bool { return v.info.Name == name })
			if i < 0 {
				return demoVM{}, false
			}
			return vms[i], true
		}
		switch req.Op {
		case helperipc.OpList:
			var out []helperipc.VMInfo
			for _, v := range vms {
				if req.All || v.info.State != helperipc.StateStopped {
					out = append(out, v.info)
				}
			}
			return &helperipc.Response{VMs: out}, nil
		case helperipc.OpInfo:
			v, ok := find(req.Name)
			if !ok {
				return &helperipc.Response{Error: "no VM named " + req.Name}, nil
			}
			d := v.detail
			return &helperipc.Response{Info: &d}, nil
		case helperipc.OpNetActivity:
			return &helperipc.Response{NetActivity: demoActivity(req.Name)}, nil
		case helperipc.OpLogs:
			v, _ := find(req.Name)
			return &helperipc.Response{Log: v.logs}, nil
		case helperipc.OpLimits:
			lim := &helperipc.HostLimits{}
			for _, v := range vms {
				if v.info.PID > 0 {
					lim.VMs++
					lim.VCPUsAllocated += v.detail.VCPUs
					lim.MemoryMiBAllocated += v.detail.MemoryMiB
				}
			}
			return &helperipc.Response{Limits: lim}, nil
		case helperipc.OpNetwork:
			return &helperipc.Response{Net: demoNet(vms)}, nil
		case helperipc.OpPolicies:
			var out []helperipc.VMPolicy
			for _, v := range vms {
				out = append(out, helperipc.VMPolicy{Name: v.info.Name, Running: v.info.State != helperipc.StateStopped, Text: v.policy})
			}
			return &helperipc.Response{Policies: out}, nil
		case helperipc.OpSecretListTyped:
			return &helperipc.Response{TypedSecrets: demoSecrets()}, nil
		case helperipc.OpControlStatus:
			c := &helperipc.ControlStatus{Durable: true}
			for _, v := range vms {
				if v.info.State != helperipc.StateStopped {
					c.VM = append(c.VM, helperipc.ControlVM{Name: v.info.Name, State: v.info.State, GPU: len(v.info.GPUs) > 0})
				}
			}
			return &helperipc.Response{Control: c}, nil
		case helperipc.OpVaultShow:
			for _, v := range demoVaults() {
				if v.Name == req.Name {
					return &helperipc.Response{Vaults: []helperipc.VaultInfo{v}}, nil
				}
			}
			return &helperipc.Response{Error: "no vault named " + req.Name}, nil
		}
		return nil, errors.New("not in the demo")
	}
}

// demoRead answers one read of the dashboard, as the run loop would.
func demoRead(a app.DashAction, vms []demoVM, be app.Backend) dashResult {
	r := dashResult{act: a, resp: &helperipc.Response{}}
	switch a.Req.Op {
	case opHost:
		r.host = demoHostData(vms)
	case opDoctor:
		r.doc = demoDoctor()
	case opForwards:
		r.fwds = demoForwards()
	case opFirewallState:
		r.fw = demoFirewall()
	case opPeerList:
		r.peers = demoPeers()
	case opDetails:
		r.det, r.err = readDetails(be, a.Req.All)
	case opProjects:
		return runProjectAction(be, a)
	case opPolicyScan:
		dirs := app.PolicyDirs()[:1] // the demo home's, not /etc
		r.pol, r.polIssues = app.ScanPolicyDirs(dirs)
		r.polFirst = app.PolicyPaths(r.pol, dirs)
		resp, _ := be(helperipc.Request{Op: helperipc.OpPolicies})
		r.live = resp.Policies
	case opStorage:
		k, ik := demoKernels()
		var infos []helperipc.VMInfo
		for _, v := range vms {
			infos = append(infos, v.info)
		}
		r.stor = &app.StorageData{Images: demoImages(), Vaults: demoVaults(), Disks: demoDisks(), Cards: demoCards(), VMs: infos, Kernels: k, ImageKernels: ik}
	case opReport:
		k, _ := demoKernels()
		var infos []helperipc.VMInfo
		for _, v := range vms {
			infos = append(infos, v.info)
		}
		pol, _ := app.ScanPolicyDirs(app.PolicyDirs()[:1])
		build := &buildinfo.Identity{Version: "v0.1.0", Revision: "6811c14d3a9e0b7f52c18d4e6a0f93b2c7d1e845", SourceState: "clean",
			GoVersion: "go1.27.4", GOOS: "linux", GOARCH: "amd64"}
		r.rep = &app.ReportData{Builds: []buildinfo.Component{{Component: "command_line", Running: build, Installed: build, Status: "same"}},
			Kernels: k, User: "demo", UID: 1000, Host: "workstation", At: demoNow, VMs: infos, Net: demoNet(vms),
			Images: demoImages(), Vaults: demoVaults(), Disks: demoDisks(), Cards: demoCards(), Secrets: demoSecrets(), Policies: pol,
			Forwards: demoForwards(), Firewall: demoFirewall()}
		r.projects, r.projectIssues = app.ProjectIndex()
	default:
		resp, err := be(a.Req)
		r.resp, r.err = resp, err
		if a.Req.Op == helperipc.OpInfo {
			r.projects, r.projectIssues = app.ProjectIndex()
		}
	}
	return r
}
