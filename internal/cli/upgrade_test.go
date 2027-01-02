package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
	"scuro/internal/upgrade"
	"scuro/internal/vaultbackup"
)

// fakeVM is a VM of fakeHost. A build is a release of the image and a kernel.
type fakeVM struct {
	running  bool
	instance int
	runs     string // build of the running boot
	sealed   string // build that the vault opens for, or ""
	next     string // build that the vault opens for too, after its key moved
}

// fakeHost is a host with one image, for the upgrade steps and for the daemon.
// It refuses what the real one refuses: a boot that does not open the vault, and
// a release older than one that was used.
type fakeHost struct {
	mu       sync.Mutex
	cpu      int // selected kernel
	rel      int // installed release
	imageCPU int // kernel in the image
	newest   int // kernel that a build here gives
	agent    int // agent in the image. The installed Scuro has agent 2
	floor    int
	vms      map[string]*fakeVM
	paused   string
	typed    string // answers on a terminal. Empty: there is none
	log      []string
	fail     string // step that fails
	cut      string // step after which scuro upgrade is killed
	dead     bool   // it was
	sick     string // VM that never answers
	card     bool
	portable upgrade.RebuildState // the image is from the isolated builder, and its rebuild has the review "sha256:now"
	problem  string               // why the image cannot be verified
	disk     bool                 // the image is an imported disk
}

func (h *fakeHost) build() string { return fmt.Sprintf("r%d-k%d", h.rel, h.cpu) }

func release(build string) (n int) {
	fmt.Sscanf(build, "r%d-", &n)
	return n
}

func (h *fakeHost) did(what string) error {
	if h.dead {
		return errors.New("scuro upgrade does not run any more")
	}
	h.dead = what == h.cut
	h.log = append(h.log, what)
	if what == h.fail {
		return errors.New("the disk is full")
	}
	return nil
}

func (h *fakeHost) facts(app.UpgradeDeps) (*app.UpgradeFacts, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	sum := func(k int) string { return fmt.Sprintf("cpu-%d", k) }
	version := func(k int) string { return fmt.Sprintf("6.18.%d-scuro-cpu", k) }
	f := &app.UpgradeFacts{ImageBytes: map[string]uint64{}, VaultBytes: map[string]uint64{}}
	f.Agent, f.Source = "agent-2", true
	f.CPU = upgrade.KernelFacts{Selected: true, Version: version(h.cpu), SHA256: sum(h.cpu), Local: true, Buildable: true, Retained: true}
	if h.newest > h.cpu {
		f.CPU.Newer, f.CPU.NewerVersion = "Linux "+version(h.newest), version(h.newest)
	}
	if h.card {
		f.GPU = upgrade.KernelFacts{Selected: true, Version: "6.18.1-scuro-gpu", SHA256: "gpu-1", Local: true, Buildable: true, Retained: true}
		f.Driver = upgrade.DriverFacts{Version: "1.0", Default: "2.0"}
	}
	f.Images = []upgrade.Image{{Name: "debian", Release: uint64(h.rel), Manifest: fmt.Sprintf("sha256:%d", h.rel), Local: true, Spec: true,
		KernelKind: "cpu", KernelVersion: version(h.imageCPU), KernelSHA256: sum(h.imageCPU), Agent: fmt.Sprintf("agent-%d", h.agent)}}
	f.Images[0].Problem, f.Images[0].Disk = h.problem, h.disk
	if h.portable != "" {
		f.Images[0].Spec, f.Images[0].Rebuild = false, &upgrade.ImageRebuild{State: h.portable, Problems: []string{"No recipe is saved"}, Review: "sha256:now"}
	}
	for name, vm := range h.vms {
		m := upgrade.Machine{Name: name, Image: "debian", KernelKind: "cpu", Running: vm.running, Paused: name == h.paused, Saved: true, Sealed: vm.sealed != ""}
		m.Unfinished = !vm.running && vm.next != ""
		build := vm.runs
		if !vm.running {
			if build = vm.sealed; vm.next != "" {
				build = vm.next
			}
		}
		if build != "" {
			var r, k int
			fmt.Sscanf(build, "r%d-k%d", &r, &k)
			m.Manifest, m.KernelSHA256 = fmt.Sprintf("sha256:%d", r), sum(k)
		}
		f.Machines = append(f.Machines, m)
	}
	slices.SortFunc(f.Machines, func(a, b upgrade.Machine) int { return strings.Compare(a.Name, b.Name) })
	return f, nil
}

func (h *fakeHost) check(*upgrader, []upgrade.Item) error   { return nil }
func (h *fakeHost) prepare(*upgrader, []upgrade.Item) error { return nil }

func (h *fakeHost) kernel(_ *upgrader, i upgrade.Item) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.did("kernel " + i.Name); err != nil {
		return err
	}
	h.cpu = h.newest
	return nil
}

func (h *fakeHost) image(_ *upgrader, i upgrade.Item) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.did("image " + i.Name); err != nil {
		return err
	}
	h.rel, h.imageCPU, h.agent = h.rel+1, h.cpu, 2
	return nil
}

func (h *fakeHost) gpu(_ *upgrader, kernel bool, driver string) error {
	return h.did(fmt.Sprintf("gpu %t %s", kernel, driver))
}

func (h *fakeHost) backup(name, recipientFile, path string) error {
	if recipientFile == "" {
		return errors.New("no recovery key")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if vm := h.vms[name]; vm.running || vm.next != "" {
		return errors.New("the VM runs, or the last upgrade of its vault is not finished")
	}
	return h.did("backup " + name)
}

// answer is the daemon.
func (h *fakeHost) answer(req helperipc.Request) helperipc.Response {
	h.mu.Lock()
	defer h.mu.Unlock()
	refuse := func(format string, a ...any) helperipc.Response {
		return helperipc.Response{Error: fmt.Sprintf(format, a...)}
	}
	info := func(name string) helperipc.VMInfo {
		vm := h.vms[name]
		v := helperipc.VMInfo{Name: name, Definition: "1", State: helperipc.StateStopped}
		if vm.running {
			v.State, v.Instance, v.Health = helperipc.StateRunning, fmt.Sprint(name, vm.instance), helperipc.HealthOK
			if name == h.sick {
				v.Health = helperipc.HealthStarting
			}
		}
		return v
	}
	if req.Op == helperipc.OpList {
		var out []helperipc.VMInfo
		for name := range h.vms {
			out = append(out, info(name))
		}
		return helperipc.Response{VMs: out}
	}
	vm := h.vms[req.Name]
	if vm == nil {
		return refuse("no VM %s", req.Name)
	}
	what := req.Op + " " + req.Name
	if req.VaultUpgrade != "" {
		what = req.VaultUpgrade + " " + req.Name
	}
	if err := h.did(what); err != nil {
		return refuse("%v", err)
	}
	switch {
	case req.Op == helperipc.OpStop:
		if req.ExpectedInstance != fmt.Sprint(req.Name, vm.instance) || req.Force {
			return refuse("wrong instance %q", req.ExpectedInstance)
		}
		if vm.next != "" && vm.runs == vm.next {
			vm.sealed, vm.next = vm.next, ""
		}
		vm.running, vm.runs = false, ""
		return helperipc.Response{}
	case req.Op == helperipc.OpStartSaved:
		build := h.build()
		switch {
		case vm.sealed != "" && req.VaultUpgrade == helperipc.VaultBootPrevious, vm.sealed != "" && vm.next == "":
			build = vm.sealed
		case vm.sealed != "":
			build = vm.next
		}
		if release(build) < h.floor {
			return refuse("release %d is older than %d", release(build), h.floor)
		}
		h.floor = max(h.floor, release(build))
		vm.running, vm.runs = true, build
		vm.instance++
		return helperipc.Response{VMs: []helperipc.VMInfo{info(req.Name)}}
	case req.VaultUpgrade == helperipc.VaultUpgradePlan && !vm.running:
		return helperipc.Response{Vaults: []helperipc.VaultInfo{{Name: req.Name, UpgradeID: "id", UpgradeChanges: []string{"image"}, UpgradeBoot: &vaultbackup.Boot{}}}}
	case req.VaultUpgrade == helperipc.VaultUpgradeApply && !vm.running && req.UpgradeID == "id":
		vm.next = h.build()
		return helperipc.Response{Vaults: []helperipc.VaultInfo{{Name: req.Name}}}
	}
	return refuse("unexpected %s", what)
}

// everyVMStarts checks what an interruption must not break: each VM can still
// start, on its old or its new versions.
func (h *fakeHost) everyVMStarts(t *testing.T) {
	t.Helper()
	for name, vm := range h.vms {
		if vm.sealed == "" || vm.running {
			continue
		}
		build := vm.sealed
		if vm.next != "" {
			build = vm.next
		}
		if release(build) < h.floor {
			t.Errorf("%s opens for %s only, and the host refuses releases before %d", name, build, h.floor)
		}
	}
}

// upgradeOn runs scuro upgrade on h and gives its exit status and output.
func upgradeOn(t *testing.T, h *fakeHost, o upgradeOptions) (int, string, string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "scuro-upgrade-")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", filepath.Join(dir, "d.sock"))
	if err != nil {
		t.Fatal(err)
	}
	socket, wait, poll := app.DaemonSocket, healthWait, healthPoll
	app.DaemonSocket, healthWait, healthPoll = filepath.Join(dir, "d.sock"), 20*time.Millisecond, time.Millisecond
	defer func() {
		app.DaemonSocket, healthWait, healthPoll = socket, wait, poll
		l.Close()
		os.RemoveAll(dir)
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			var req helperipc.Request
			if proto.ReadMax(c, daemon.TypeRequest, &req, helperipc.MaxFrame) == nil {
				proto.WriteMax(c, daemon.TypeResponse, h.answer(req), helperipc.MaxFrame)
			}
			c.Close()
		}
	}()
	var out, errs bytes.Buffer
	h.log = nil
	rc := (&upgrader{o: o, in: strings.NewReader(h.typed), out: &out, err: &errs, work: h, uid: 1000, asks: h.typed != ""}).main()
	return rc, out.String(), errs.String()
}

// oldHost has a newer Scuro than its image, a newer kernel to build, a stopped
// and two running VMs with a sealed vault, and an ordinary running VM.
func oldHost() *fakeHost {
	return &fakeHost{cpu: 1, newest: 2, rel: 1, imageCPU: 1, agent: 1, floor: 1, vms: map[string]*fakeVM{
		"db":  {running: true, instance: 1, runs: "r1-k1", sealed: "r1-k1"},
		"log": {running: true, instance: 1, runs: "r1-k1", sealed: "r1-k1"},
		"off": {sealed: "r1-k1"},
		"web": {running: true, instance: 1, runs: "r1-k1"},
	}}
}

func TestUpgradeCheckChangesNothing(t *testing.T) {
	h := oldHost()
	rc, out, errs := upgradeOn(t, h, upgradeOptions{check: true})
	if rc != upgradeExists || errs != "" || len(h.log) != 0 {
		t.Fatalf("%d %q %v", rc, errs, h.log)
	}
	for _, want := range []string{"CPU Kernel", "6.18.1-scuro-cpu", "Image debian", "Waits for db, log", "6 components are out of date"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}

	rc, out, _ = upgradeOn(t, h, upgradeOptions{check: true, json: true, restart: true})
	var got struct {
		UpToDate        bool `json:"up_to_date"`
		Outdated, Ready int
		Items           []struct {
			Component, Name, State, Action string
			Ready                          bool
		}
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil || rc != upgradeExists {
		t.Fatalf("%d %v\n%s", rc, err, out)
	}
	if got.UpToDate || got.Outdated != 6 || got.Ready != 6 || len(got.Items) != 6 || got.Items[2].Action != "upgrade_vault" || !got.Items[2].Ready {
		t.Errorf("%+v", got)
	}
}

func TestUpgradeOfACurrentHostDoesNothing(t *testing.T) {
	h := oldHost()
	h.newest, h.agent = 1, 2
	for _, o := range []upgradeOptions{{}, {check: true}, {restart: true, yes: true}} {
		if rc, out, errs := upgradeOn(t, h, o); rc != 0 || errs != "" || len(h.log) != 0 || !strings.Contains(out, "Everything is up to date") {
			t.Errorf("%+v: %d %q %q %v", o, rc, out, errs, h.log)
		}
	}
}

func TestUpgradeWithoutRestartLeavesRunningVMs(t *testing.T) {
	h := oldHost()
	rc, out, errs := upgradeOn(t, h, upgradeOptions{yes: true, noBackup: true})
	if rc != 0 || errs != "" || !reflect.DeepEqual(h.log, []string{"kernel cpu", "plan off", "apply off"}) {
		t.Fatalf("%d %q %v", rc, errs, h.log)
	}
	if !strings.Contains(out, "Cannot change while these VMs run: db, log") || !strings.Contains(out, "scuro upgrade -restart") {
		t.Errorf("the rest is not named:\n%s", out)
	}
	h.everyVMStarts(t)
}

func TestUpgradeMovesEveryVaultBeforeTheFirstStart(t *testing.T) {
	h := oldHost()
	recipient, dir := upgradeRecipient(t), t.TempDir()
	rc, out, errs := upgradeOn(t, h, upgradeOptions{yes: true, restart: true, backupDir: dir, recipientFile: recipient})
	want := append(slices.Clone(upgradeSteps), "start-saved web")
	if rc != 0 || errs != "" || !reflect.DeepEqual(h.log, want) {
		t.Fatalf("%d %q\n%v\n%s", rc, errs, h.log, out)
	}
	if h.vms["off"].running || h.vms["db"].runs != "r2-k2" || h.vms["web"].runs != "r2-k2" {
		t.Errorf("%+v %+v %+v", h.vms["off"], h.vms["db"], h.vms["web"])
	}
	if strings.Contains(out, "still out of date") {
		t.Errorf("%s", out)
	}
	h.everyVMStarts(t)
	if rc, out, _ := upgradeOn(t, h, upgradeOptions{yes: true, restart: true}); rc != 0 || len(h.log) != 0 {
		t.Errorf("another run is not done: %d %v\n%s", rc, h.log, out)
	}
}

// upgradeSteps are the steps of an upgrade of oldHost with -restart.
var upgradeSteps = []string{"kernel cpu", "image debian", "stop db", "backup db", "plan db", "apply db",
	"stop log", "backup log", "plan log", "apply log", "backup off", "plan off", "apply off", "start-saved db", "start-saved log", "stop web"}

// A run that is killed after any step cleans nothing up. Each VM must still be
// able to start, and another run must finish the upgrade.
func TestUpgradeContinuesAfterAnInterruption(t *testing.T) {
	recipient, dir := upgradeRecipient(t), t.TempDir()
	o := upgradeOptions{yes: true, restart: true, backupDir: dir, recipientFile: recipient}
	for _, step := range upgradeSteps {
		h := oldHost()
		h.cut = step
		upgradeOn(t, h, o)
		if h.log[len(h.log)-1] != step {
			t.Errorf("%s: not the last step of %v", step, h.log)
		}
		h.everyVMStarts(t)
		h.cut, h.dead = "", false
		if rc, out, errs := upgradeOn(t, h, o); rc != 0 || strings.Contains(out, "still out of date") {
			t.Errorf("%s: another run did not finish: %d %q\n%s", step, rc, errs, out)
		}
		h.everyVMStarts(t)
	}
}

// After a failed step, the VMs run again, and another run finishes the upgrade.
func TestUpgradeContinuesAfterAFailedStep(t *testing.T) {
	recipient, dir := upgradeRecipient(t), t.TempDir()
	o := upgradeOptions{yes: true, restart: true, backupDir: dir, recipientFile: recipient}
	for _, step := range upgradeSteps {
		h := oldHost()
		h.fail = step
		rc, _, errs := upgradeOn(t, h, o)
		if rc != 1 || !strings.Contains(errs, "disk is full") {
			t.Errorf("%s: %d %q", step, rc, errs)
		}
		h.everyVMStarts(t)
		if !h.vms["web"].running {
			t.Errorf("%s: an ordinary VM was stopped and not started", step)
		}
		// After the last vault moved, the VMs start with the new versions.
		started := slices.Index(upgradeSteps, step) > slices.Index(upgradeSteps, "apply off")
		for _, name := range []string{"db", "log"} {
			vm, want := h.vms[name], "r1-k1"
			if started {
				want = "r2-k2"
			}
			if "start-saved "+name != step && (!vm.running || vm.runs != want) {
				t.Errorf("%s: %s does not run on %s: %+v", step, name, want, vm)
			}
		}
		h.fail = ""
		if rc, out, errs := upgradeOn(t, h, o); rc != 0 || strings.Contains(out, "still out of date") {
			t.Errorf("%s: another run did not finish: %d %q\n%s", step, rc, errs, out)
		}
	}
}

// A vault that never moves holds back only its own VM.
func TestUpgradeMovesTheOtherVaultsAfterOneFails(t *testing.T) {
	h := oldHost()
	h.vms["bad"] = &fakeVM{sealed: "r1-k1"}
	h.vms["db"].running, h.vms["db"].runs = false, ""
	h.fail = "plan bad"
	rc, out, errs := upgradeOn(t, h, upgradeOptions{yes: true, restart: true, noBackup: true})
	want := []string{"kernel cpu", "image debian", "plan bad", "plan db", "apply db", "plan off", "apply off"}
	if rc != 1 || !reflect.DeepEqual(h.log, want) || strings.Count(errs, "disk is full") != 1 {
		t.Fatalf("%d %v %q", rc, h.log, errs)
	}
	if !strings.Contains(out, "VM off") || !h.vms["log"].running {
		t.Errorf("%+v\n%s", h.vms["log"], out)
	}
	h.everyVMStarts(t)
}

func TestUpgradeStopsAtAnUnhealthyVM(t *testing.T) {
	h := oldHost()
	h.sick = "db"
	rc, out, errs := upgradeOn(t, h, upgradeOptions{yes: true, restart: true, noBackup: true})
	if rc != 1 || !strings.Contains(errs, "db is not healthy") || !strings.Contains(errs, "scuro logs db") {
		t.Fatalf("%d %q", rc, errs)
	}
	if strings.Contains(errs, "-recover") {
		t.Errorf("the old image cannot start any more, but recovery is offered:\n%s", errs)
	}
	if !h.vms["log"].running {
		t.Errorf("log was stopped and not started: %v", h.log)
	}
	if h.vms["web"].runs != "r1-k1" || slices.Contains(h.log, "stop web") {
		t.Errorf("web changed after the failure: %v\n%s", h.log, out)
	}

	// With a new kernel only, the previous boot still starts.
	h = oldHost()
	h.cpu, h.imageCPU, h.agent, h.sick = 2, 2, 2, "db"
	if _, _, errs = upgradeOn(t, h, upgradeOptions{yes: true, restart: true, noBackup: true}); !strings.Contains(errs, "scuro start -recover db") {
		t.Errorf("no recovery: %s", errs)
	}
	if vm := h.vms["log"]; !vm.running || vm.runs != "r1-k1" {
		t.Errorf("log does not run with its old versions: %+v", vm)
	}
}

func TestUpgradeAsksForABackupBeforeAVaultMoves(t *testing.T) {
	h := oldHost()
	rc, _, errs := upgradeOn(t, h, upgradeOptions{yes: true, restart: true})
	if rc != 1 || len(h.log) != 0 || !strings.Contains(errs, "-backup-dir") || !strings.Contains(errs, "-no-backup") {
		t.Fatalf("%d %v %q", rc, h.log, errs)
	}
	rc, _, errs = upgradeOn(t, h, upgradeOptions{yes: true, restart: true, backupDir: t.TempDir(), recipientFile: "/does/not/exist"})
	if rc != 1 || len(h.log) != 0 || !strings.Contains(errs, "recovery key") {
		t.Fatalf("%d %v %q", rc, h.log, errs)
	}
}

func TestUpgradeAsksOnATerminalToGoOnWithoutABackup(t *testing.T) {
	h := oldHost()
	h.typed = "n\n"
	rc, out, errs := upgradeOn(t, h, upgradeOptions{})
	if rc != 1 || len(h.log) != 0 || !strings.Contains(out, "The upgrade changes the encrypted vault of off. Continue without a backup?") || !strings.Contains(errs, "-backup-dir") {
		t.Fatalf("%d %v %q %q", rc, h.log, out, errs)
	}
	// The question about the whole upgrade comes next. The test has no terminal for it.
	h.typed = "y\n"
	if rc, _, errs = upgradeOn(t, h, upgradeOptions{}); rc != 2 || len(h.log) != 0 || strings.Contains(errs, "backup") {
		t.Fatalf("%d %v %q", rc, h.log, errs)
	}
}

func TestUpgradeGoesOnWithoutABackupAfterTheAnswer(t *testing.T) {
	h := oldHost()
	h.typed = "y\n"
	rc, _, errs := upgradeOn(t, h, upgradeOptions{yes: true})
	if rc != 0 || !slices.Contains(h.log, "apply off") || slices.Contains(h.log, "backup off") {
		t.Fatalf("%d %v %q", rc, h.log, errs)
	}
}

func TestUpgradeNeedsAnAnswer(t *testing.T) {
	h := oldHost()
	if rc, _, errs := upgradeOn(t, h, upgradeOptions{noBackup: true}); rc != 2 || len(h.log) != 0 || !strings.Contains(errs, "-y") {
		t.Fatalf("%d %v %q", rc, h.log, errs)
	}
}

func TestUpgradeOfTheGPUDriver(t *testing.T) {
	h := oldHost()
	h.card = true
	rc, _, errs := upgradeOn(t, h, upgradeOptions{yes: true, only: []upgrade.Component{upgrade.GPU}})
	if rc != 0 || errs != "" || !reflect.DeepEqual(h.log, []string{"gpu false 2.0"}) {
		t.Fatalf("%d %q %v", rc, errs, h.log)
	}
}

func TestUpgradeOptionsThatDoNotGoTogether(t *testing.T) {
	for _, args := range [][]string{{"-json"}, {"-no-backup", "-backup-dir", "/b", "-recipient-file", "/r"}, {"-backup-dir", "/b"}, {"-only", "programs"}, {"extra"},
		{"-image", "debian", "-only", "images"}, {"-image", "debian", "-restart"}, {"-image", "debian", "-no-backup"}, {"-image", ""}, {"-update-packages"}, {"-review", "sha256:now"}, {"-image", "debian", "-review", ""}, {"-check", "-image", "debian", "-review", "sha256:now"}} {
		var out, errs bytes.Buffer
		if rc := upgradeCmd(args, strings.NewReader(""), &out, &errs); rc != 2 || errs.Len() == 0 {
			t.Errorf("%v: %d %q", args, rc, errs.String())
		}
	}
	var out, errs bytes.Buffer
	if rc := (&upgrader{out: &out, err: &errs}).main(); rc != 1 || !strings.Contains(errs.String(), "not as root") {
		t.Errorf("root: %d %q", rc, errs.String())
	}
}

func upgradeRecipient(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "keys")
	var out, errs bytes.Buffer
	if rc := vaultCmd([]string{"keygen", "-dir", dir}, &out, &errs); rc != 0 {
		t.Fatalf("%d %s", rc, errs.String())
	}
	return filepath.Join(dir, "recipient.pub")
}

func TestUpgradeCountsTheDiskSpaceOfAllSteps(t *testing.T) {
	t.Setenv("SCURO_KERNEL_DIR", "/kernels")
	u := &upgrader{o: upgradeOptions{backupDir: "/backups"}, root: "/src", facts: &app.UpgradeFacts{
		Facts:      upgrade.Facts{Machines: []upgrade.Machine{{Name: "db", Image: "debian"}}},
		ImageBytes: map[string]uint64{"debian": 1 << 30}, VaultBytes: map[string]uint64{"db": 20 << 30},
	}}
	got := map[string]uint64{}
	for _, d := range u.diskNeeds([]upgrade.Item{
		{Component: upgrade.Kernel, Name: "cpu", Action: upgrade.Rebuild},
		{Component: upgrade.GPU, Name: "gpu", Action: upgrade.Rebuild},
		{Component: upgrade.GPU, Name: "driver", Action: upgrade.Rebuild},
		{Component: upgrade.Images, Name: "debian", Action: upgrade.Rebuild},
		{Component: upgrade.Machines, Name: "db", Action: upgrade.UpgradeVault},
	}) {
		got[d.Dir] += d.Bytes >> 30
	}
	if want := (map[string]uint64{"/kernels": 18, helperipc.DefaultImagesDir: 1, "/src": 6, "/backups": 21}); !reflect.DeepEqual(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
	if got := u.diskNeeds([]upgrade.Item{{Component: upgrade.Kernel, Name: "cpu", Action: upgrade.Install}}); len(got) != 0 {
		t.Errorf("a kernel from the package needs no build space: %v", got)
	}
}

// An image that cannot be compared is not up to date, and nobody knows whether it
// is out of date.
func TestUpgradeOfAnImageThatCannotBeCompared(t *testing.T) {
	for name, change := range map[string]func(*fakeHost){
		"unreadable": func(h *fakeHost) { h.problem = "unreadable manifest" },
		"a disk":     func(h *fakeHost) { h.disk = true },
	} {
		h := oldHost()
		h.newest = 1
		h.vms = nil
		change(h)
		for _, o := range []upgradeOptions{{yes: true}, {check: true}} {
			o.image = "debian"
			if rc, out, errs := upgradeOn(t, h, o); rc != 1 || len(h.log) != 0 || strings.Contains(out, "up to date") || !strings.Contains(errs, "cannot be compared") {
				t.Errorf("%s, %+v: %d\n%s%s", name, o, rc, out, errs)
			}
			o.image = ""
			if rc, out, errs := upgradeOn(t, h, o); rc != 0 || errs != "" || strings.Contains(out, "OK") || !strings.Contains(out, "1 component was not compared") {
				t.Errorf("%s, all, %+v: %d\n%s%s", name, o, rc, out, errs)
			}
		}
		for image, want := range map[string]int{"debian": 1, "": 0} {
			rc, out, _ := upgradeOn(t, h, upgradeOptions{check: true, json: true, image: image})
			var got struct {
				UpToDate bool `json:"up_to_date"`
				Unknown  int
			}
			// Without -image, up_to_date only says that outdated is 0.
			if err := json.Unmarshal([]byte(out), &got); err != nil || rc != want || got.Unknown != 1 || got.UpToDate != (image == "") {
				t.Errorf("%s, %q: %d %v\n%s", name, image, rc, err, out)
			}
		}
	}
}

func TestUpgradeOfOneImage(t *testing.T) {
	stopped := func(h *fakeHost) {
		for _, vm := range h.vms {
			vm.running, vm.runs = false, ""
		}
	}
	for name, c := range map[string]struct {
		state upgrade.RebuildState
		host  func(*fakeHost)
		o     upgradeOptions
		rc    int
		log   string
		says  string
	}{
		"its recipe is saved":        {state: upgrade.Rebuildable, host: stopped, o: upgradeOptions{yes: true}, log: "image debian", says: "These VMs still use the earlier build: db, log, off"},
		"check":                      {state: upgrade.Rebuildable, host: stopped, o: upgradeOptions{check: true}, rc: 3, says: "Build Here"},
		"a review in a script":       {state: upgrade.NeedsReview, host: stopped, o: upgradeOptions{yes: true}, rc: 1, says: "A person must review this rebuild first"},
		"a review without an answer": {state: upgrade.NeedsReview, host: stopped, rc: 1, says: "A person must review this rebuild first"},
		"a review":                   {state: upgrade.NeedsReview, host: func(h *fakeHost) { stopped(h); h.typed = "y\n" }, rc: 2, says: "Run it in a terminal"}, // the test has none
		"offline":                    {state: upgrade.Rebuildable, host: stopped, o: upgradeOptions{yes: true, offline: true}, rc: 1, says: "a build downloads packages"},
		"offline, a build file":      {host: stopped, o: upgradeOptions{yes: true, offline: true}, rc: 1, says: "a build downloads packages"},
		"offline check":              {state: upgrade.Rebuildable, host: stopped, o: upgradeOptions{check: true, offline: true}, rc: 3, says: "Build Here"},
		"reviewed elsewhere":         {state: upgrade.NeedsReview, host: stopped, o: upgradeOptions{yes: true, review: "sha256:now"}, log: "image debian", says: "These VMs still use the earlier build"},
		"changed after the review":   {state: upgrade.NeedsReview, host: stopped, o: upgradeOptions{yes: true, review: "sha256:then"}, rc: 1, says: "changed after the review. Nothing was built"},
		"changed, and its recipe is": {state: upgrade.Rebuildable, host: stopped, o: upgradeOptions{yes: true, review: "sha256:then"}, rc: 1, says: "changed after the review. Nothing was built"},
		"a digest for a build file":  {host: stopped, o: upgradeOptions{yes: true, review: "sha256:now"}, rc: 1, says: "-review is for an image that the isolated builder made"},
		"blocked":                    {state: upgrade.Blocked, host: stopped, o: upgradeOptions{yes: true}, rc: 1, says: "cannot be upgraded now"},
		"a vault in use":             {state: upgrade.Rebuildable, o: upgradeOptions{yes: true}, rc: 1, says: "Stop these VMs, then run the same command again"},
		"from a build file":          {host: stopped, o: upgradeOptions{yes: true}, log: "image debian", says: "Upgraded 1 component"},
		"new packages from a file":   {host: stopped, o: upgradeOptions{yes: true, packages: true}, rc: 1, says: "is not one of them"},
		"no such image":              {o: upgradeOptions{yes: true, image: "other"}, rc: 1, says: "There is no image other"},
		"up to date":                 {state: upgrade.Rebuildable, host: func(h *fakeHost) { h.agent = 2 }, o: upgradeOptions{yes: true}, says: "The image debian is up to date"},
	} {
		t.Run(name, func(t *testing.T) {
			h := oldHost()
			h.portable = c.state
			if c.host != nil {
				c.host(h)
			}
			if c.o.image == "" {
				c.o.image = "debian"
			}
			rc, out, errs := upgradeOn(t, h, c.o)
			if got := strings.Join(h.log, ", "); rc != c.rc || got != c.log || !strings.Contains(out+errs, c.says) {
				t.Errorf("rc %d, steps %q\n%s%s", rc, got, out, errs)
			}
		})
	}
}
