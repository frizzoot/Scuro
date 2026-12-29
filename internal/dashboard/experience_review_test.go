package dashboard

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"scuro/internal/app"
	"scuro/internal/fit"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

func TestExperienceReviewReach(t *testing.T) {
	m := detailModel()
	m.infoSec = detReach
	m.h = 90
	m.info.Live = true
	m.info.Egress = nil
	m.info.Routes = []string{"db:5432"}
	m.info.SavedPolicyHash = ""
	m.info.SavedChanges = nil
	out := plainRender(m)
	if !strings.Contains(out, "ACCESS") {
		t.Fatal("missing Access table")
	}
	for _, bad := range []string{"Every outbound connection is refused", "The saved policy matches the running one"} {
		if strings.Contains(out, bad) {
			t.Errorf("unsupported claim with a VM route and no saved hash: %s", bad)
		}
	}
}

// The dashboard re-execs this test binary as scuro ssh. Simulate a wait
// that receives the terminal's interrupt and returns the normal cancel code.
func init() {
	if os.Getenv("SCURO_TEST_CONNECT_PTY") == "1" && len(os.Args) > 1 && os.Args[1] == "ssh" {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGINT)
		fmt.Println("SSH_WAIT_READY")
		select {
		case <-ch:
			os.Exit(130)
		case <-time.After(8 * time.Second):
			os.Exit(1)
		}
	}
}
func TestExperienceReviewInterrupt(t *testing.T) {
	if os.Getenv("SCURO_TEST_CONNECT_PTY") == "1" {
		be := func(req helperipc.Request) (*helperipc.Response, error) {
			r := &helperipc.Response{}
			if req.Op == helperipc.OpList {
				r.VMs = []helperipc.VMInfo{{Name: "reviewbox", PID: 42, Instance: "i7", State: helperipc.StateRunning, HostPorts: []int{22}}}
			}
			return r, nil
		}
		if err := runDashboard(be, os.Stdin, os.Stdout, time.Hour, false); err != nil {
			t.Fatal(err)
		}
		return
	}
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("PTY unavailable: %v", err)
	}
	defer master.Close()
	var unlock, number uint32
	if err := term.Ioctl(int(master.Fd()), syscall.TIOCSPTLCK, unsafe.Pointer(&unlock)); err != nil {
		t.Fatal(err)
	}
	if err := term.Ioctl(int(master.Fd()), syscall.TIOCGPTN, unsafe.Pointer(&number)); err != nil {
		t.Fatal(err)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer slave.Close()
	ws := struct{ Row, Col, X, Y uint16 }{Row: 32, Col: 140}
	if err := term.Ioctl(int(slave.Fd()), syscall.TIOCSWINSZ, unsafe.Pointer(&ws)); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^TestExperienceReviewInterrupt$")
	cmd.Env = append(os.Environ(), "SCURO_TEST_CONNECT_PTY=1", "HOME="+t.TempDir(), "TERM=xterm-256color", "GORACE=atexit_sleep_ms=0")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	slave.Close()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() {
		if cmd.Process != nil {
			cmd.Process.Kill()
		}
	}()
	chunks := make(chan []byte, 64)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		defer close(chunks)
		buf := make([]byte, 8192)
		for {
			n, err := master.Read(buf)
			if n > 0 {
				select {
				case chunks <- bytes.Clone(buf[:n]):
				case <-stop:
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	var all, pending []byte
	wait := func(want ...string) {
		t.Helper()
		deadline := time.NewTimer(10 * time.Second)
		defer deadline.Stop()
		containsAll := func() bool {
			for _, text := range want {
				if !bytes.Contains(pending, []byte(text)) {
					return false
				}
			}
			return true
		}
		for !containsAll() {
			select {
			case b, ok := <-chunks:
				if !ok {
					t.Fatal("terminal closed before expected screen")
				}
				pending, all = append(pending, b...), append(all, b...)
				if len(all) > 4<<20 {
					t.Fatal("terminal output exceeded test bound")
				}
			case <-deadline.C:
				t.Fatalf("terminal did not reach %q, output %q", want, all)
			}
		}
		pending = nil
	}
	send := func(text string) {
		t.Helper()
		if _, err := master.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	// The first frames can arrive in one read, and a diff redraw does not
	// repeat an unchanged row, so wait for both before pressing a key.
	wait("Scuro Dashboard", "reviewbox")
	send("o")
	wait("SSH_WAIT_READY")
	send("\x03")
	// A redraw alone is insufficient. A queued SIGINT can exit the next loop.
	select {
	case err := <-done:
		t.Fatalf("dashboard exited after Ctrl-C during SSH wait: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	send("o")
	wait("SSH_WAIT_READY")
	send("\x03")
	wait("Scuro Dashboard")
	send("q")
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("dashboard no longer handles q")
	}
}
func TestExperienceReviewCapacity(t *testing.T) {
	m := newVMModel(t, "box")
	nvRow(m, nvImage)
	pick(t, m, "base")
	nvRow(m, nvTemplate)
	pick(t, m, "Blank Policy")
	a := press(m, "p")
	if a == nil || a.Req.Op != helperipc.OpStartPlan || a.Req.Image != "base" {
		t.Fatalf("plan action: %+v", a)
	}
	result := dashResult{act: *a, resp: &helperipc.Response{StartPlan: &helperipc.StartPlan{
		Name: "box", Image: "base", Capacity: fit.Assessment{GuestMemoryMiB: 2048, AvailableMemoryKiB: 1 << 20, Problems: []string{"Insufficient host memory"}},
	}}}
	m.result(result)
	press(m, "\x1b")
	if v, _, _ := m.nvValue(nvCapacity); v != "Insufficient" {
		t.Fatalf("expected Insufficient, got %q", v)
	}
	if a := press(m, "y"); a != nil && a.Req.Op == opNewVMStart {
		t.Error("Create and Start submitted with a known memory shortage")
	}
}

func reviewDebianTemplate(t *testing.T, hostExec bool) *dashModel {
	t.Helper()
	m := personalDebian(t, func(s string) string {
		if hostExec {
			return strings.Replace(s, `"network": {`, `"network": {"host_exec":true,`, 1)
		}
		return s
	})
	if m.nv.tmpl.Pol.Network.HostExec != hostExec {
		t.Fatal("host commands not as asked")
	}
	return m
}

// personalDebian opens New VM for the Debian image with a personal
// debian.json, the installed one changed by edit, in place of the installed
// policy.
func personalDebian(t *testing.T, edit func(string) string) *dashModel {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("SCURO_POLICY_PATH", dir)
	data, err := os.ReadFile("../../images/debian/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	installed := bytes.Clone(data)
	data = []byte(edit(string(data)))
	if err = os.WriteFile(filepath.Join(dir, "debian.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	writeDebianKey(t, t.TempDir())
	m := newVMModel(t, "box")
	m.polFiles = scanPolicies(dir)
	if len(m.polFiles) != 1 || m.polFiles[0].Pol == nil {
		t.Fatal("invalid personal policy fixture")
	}
	fallback := m.polFiles[0]
	fallback.Text = installed
	fallback.Pol, err = policy.Parse(installed)
	if err != nil {
		t.Fatal(err)
	}
	fallback.Path = filepath.Join(app.SystemPolicyDir, "debian.json")
	m.polFiles = append(m.polFiles, fallback)
	m.nvImageDefaults()
	if !m.nv.autoPolicy || m.nv.tmpl == nil {
		t.Fatalf("missing automatic template: %s", m.nvBlocker())
	}
	return m
}

func TestExperienceReviewChangeImage(t *testing.T) {
	m := reviewDebianTemplate(t, false)
	nvRow(m, nvCPU)
	pick(t, m, "4")
	nvRow(m, nvInternet)
	pick(t, m, "None")
	nvRow(m, nvImage)
	pick(t, m, "base")
	if m.nv.vcpus != 4 {
		t.Errorf("image change lost explicit CPU count, now %d", m.nv.vcpus)
	}
	nvRow(m, nvImage)
	pick(t, m, "debian")
	p, _, err := m.compose()
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Network.Egress) > 0 {
		t.Errorf("switching back to Debian silently reversed Internet None: %+v", p.Network.Egress)
	}
}

func TestExperienceReviewPersonalPolicy(t *testing.T) {
	m := reviewDebianTemplate(t, true)
	if why := m.nvBlocker(); why != "" {
		t.Fatalf("invalid fixture: %s", why)
	}
	if a := press(m, "c"); a != nil && a.Req.Op == opNewVMStart {
		t.Error("submitted broader personal policy with host commands before explicit review")
	}
}

func TestExperienceReviewPersistentDisk(t *testing.T) {
	m := newVMModel(t, "box")
	im := helperipc.ImageInfo{Name: "imported", Boot: "disk", Tier: "native"}
	m.stor.Images = append(m.stor.Images, im)
	m.nvChooseImage(im)
	m.setNVTemplate(nil)
	p, _, err := m.compose()
	if err != nil {
		t.Fatal(err)
	}
	if p.Boot.Disk != "" || p.Resources.VaultMiB != 0 {
		t.Fatal("expected default imported disk without a vault")
	}
	if strings.Contains(strings.Join(m.nvNotes(), " "), "No files stay") {
		t.Error("persistent imported disk described as disposable")
	}
}

// A second New VM opens with a populated cache. Remove host_exec on disk
// before opening it, then supply the fresh scan through the normal result path.
func TestExperienceReviewPolicyRefresh(t *testing.T) {
	m := reviewDebianTemplate(t, true)
	path := m.nv.tmpl.Path
	m.setPolicies(m.polFiles, nil)
	data, err := os.ReadFile("../../images/debian/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	m.mode = modeList
	a := press(m, "n")
	if a == nil || a.Req.Op != opStorage {
		t.Fatal("expected storage refresh")
	}
	scan := m.result(dashResult{act: *a, resp: &helperipc.Response{}, stor: m.stor})
	if scan == nil || scan.Req.Op != opPolicyScan {
		t.Fatal("expected policy refresh")
	}
	files := scanPolicies(filepath.Dir(path))
	if len(files) != 1 || files[0].Pol == nil || files[0].Pol.Network.HostExec {
		t.Fatal("expected a fresh policy without host_exec")
	}
	m.result(dashResult{act: *scan, pol: files})
	p, _, err := m.compose()
	if err != nil {
		t.Fatal(err)
	}
	if p.Network.HostExec && m.nvBlocker() == "" {
		t.Error("new form still permits host commands after a successful refresh removed the grant")
	}
}

func TestExperienceReviewStoppedWithoutClient(t *testing.T) {
	withoutSSHClient(t)
	m := connectModel()
	m.selectVM("idle")
	if a := press(m, "o"); a != nil && a.Req.Op == helperipc.OpStartSaved {
		t.Error("submitted start for SSH when the host has no SSH client")
	}
}

func TestExperienceReviewServicePort(t *testing.T) {
	m := reviewDebianTemplate(t, false)
	file := *m.nv.tmpl
	file.Text = bytes.Replace(file.Text, []byte(`"port": 22`), []byte(`"port": 8080`), 1)
	p, err := policy.Parse(file.Text)
	if err != nil {
		t.Fatal(err)
	}
	file.Pol = p
	m.setNVTemplate(&file)
	effective, _, err := m.compose()
	if err != nil {
		t.Fatal(err)
	}
	ports := hostPortsOf(effective)
	if len(ports) != 1 || ports[0] != 8080 {
		t.Fatalf("expected only port 8080, got %v", ports)
	}
	if m.nvActs()[0].connect {
		t.Error("Debian with only port 8080 from host defaults to SSH")
	}
}

func TestExperienceReviewRetryTarget(t *testing.T) {
	m := connectModel()
	m.listSec = listStopped
	other := helperipc.VMInfo{Name: "other", State: helperipc.StateStopped, Definition: "d3", HostPorts: []int{22}}
	m.setVMs([]helperipc.VMInfo{{Name: "idle", State: helperipc.StateStopped, Definition: "d2", HostPorts: []int{22}}, other})
	if !m.selectVM("idle") {
		t.Fatal("missing idle")
	}
	start := press(m, "o")
	if start == nil || start.Req.Op != helperipc.OpStartSaved {
		t.Fatal("expected start")
	}
	live := helperipc.VMInfo{Name: "idle", State: helperipc.StateRunning, PID: 123, Instance: "i5", HostPorts: []int{22}}
	login := m.result(dashResult{act: *start, resp: &helperipc.Response{VMs: []helperipc.VMInfo{live}}})
	if login == nil || login.Req.Op != opConnect {
		t.Fatal("expected login")
	}
	list := m.result(dashResult{act: *login, resp: &helperipc.Response{Log: "255"}})
	if list == nil || list.Req.Op != helperipc.OpList {
		t.Fatal("expected refresh")
	}
	m.result(dashResult{act: *list, resp: &helperipc.Response{VMs: []helperipc.VMInfo{live, other}}})
	if !strings.Contains(m.status, "Press o to try again") {
		return
	}
	before := m.status
	a := press(m, "o")
	if a != nil && (a.Req.Op != opConnect || a.Req.Name != "idle" || len(a.Argv) != 1 || a.Argv[0] != "i5") {
		t.Fatalf("after %q, o issued %s for %q", before, a.Req.Op, a.Req.Name)
	}
}

// A broader personal copy asks first; choosing it is bound to its text,
// and the installed policy is the other way on.
func TestExperienceFixPersonalPolicyChoice(t *testing.T) {
	m := reviewDebianTemplate(t, true)
	if a := press(m, "c"); a != nil || m.mode != modeMenu {
		t.Fatalf("expected the policy question, got %+v mode %v", a, m.mode)
	}
	if m.menu.sel != 0 || m.menu.items[0].label != "Cancel" {
		t.Fatalf("Cancel must be first and chosen: %+v", m.menu.items)
	}
	if !strings.Contains(strings.Join(m.menu.info, " "), "run commands and copy files") {
		t.Fatalf("the question does not name the addition: %q", m.menu.info)
	}
	plainRender(m) // every listed change is shown before a choice counts
	a := pick(t, m, "Use Personal Policy")
	if a == nil || a.Req.Op != opNewVMStart || !a.Connect {
		t.Fatalf("Use Personal Policy did not continue: %+v", a)
	}
	sent, err := policy.Parse([]byte(a.Req.Policy))
	if err != nil || !sent.Network.HostExec {
		t.Fatalf("sent %+v %v", sent, err)
	}

	m = reviewDebianTemplate(t, true)
	press(m, "y")
	plainRender(m)
	pick(t, m, "Use Installed Policy")
	if m.mode != modeLaunch || m.nv.tmpl == nil || m.nv.tmpl.Pol.Network.HostExec {
		t.Fatalf("installed policy not chosen: mode %v", m.mode)
	}

	// The installed default alone asks nothing.
	m = reviewDebianTemplate(t, false)
	if o := m.nvOverrideReview(); o != nil {
		t.Fatalf("an equal copy asks: %+v", o)
	}
}

// Capacity: a check for another configuration neither blocks nor allows.
func TestExperienceFixStaleShortage(t *testing.T) {
	m := newVMModel(t, "box")
	nvRow(m, nvImage)
	pick(t, m, "base")
	nvRow(m, nvTemplate)
	pick(t, m, "Blank Policy")
	a := press(m, "p")
	m.result(dashResult{act: *a, resp: &helperipc.Response{StartPlan: &helperipc.StartPlan{
		Name: "box", Image: "base", Capacity: fit.Assessment{Problems: []string{"Insufficient host memory"}},
	}}})
	press(m, "\x1b")
	if a := press(m, "y"); a != nil || !strings.Contains(m.status, "Insufficient host memory") {
		t.Fatalf("shortage not shown: %+v %q", a, m.status)
	}
	if a := press(m, "s"); a == nil || a.Req.Op != opNewVM {
		t.Fatalf("Save Stopped must stay available: %+v %q", a, m.status)
	}
}
