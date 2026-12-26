package cli

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/gpu"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

// fakeCardsDaemon answers every request with the given cards.
func fakeCardsDaemon(t *testing.T, cards []helperipc.GPUCard) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "scuro-gpu-")
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	old := app.DaemonSocket
	app.DaemonSocket = sock
	t.Cleanup(func() { app.DaemonSocket = old; l.Close(); os.RemoveAll(dir) })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var req helperipc.Request
				if proto.ReadMax(c, daemon.TypeRequest, &req, helperipc.MaxFrame) != nil {
					return
				}
				proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{Cards: cards}, helperipc.MaxFrame)
			}()
		}
	}()
}

func TestTakeRefusesAMonitorWithoutConfirmation(t *testing.T) {
	fakeCardsDaemon(t, []helperipc.GPUCard{{Addr: "0000:01:00.0", State: helperipc.CardHost, Displays: []string{"DP-1"}}})
	var out, errb bytes.Buffer
	if rc := gpuTake(nil, &out, &errb); rc != 1 {
		t.Fatalf("rc = %d, want 1 (output %q %q)", rc, out.String(), errb.String())
	}
	for _, want := range []string{"DP-1", "-y"} {
		if !strings.Contains(errb.String(), want) {
			t.Fatalf("refusal %q lacks %q", errb.String(), want)
		}
	}
}

func TestTakeRejectsUnknownArguments(t *testing.T) {
	var out, errb bytes.Buffer
	if rc := gpuTake([]string{"--force"}, &out, &errb); rc != 2 {
		t.Fatalf("rc = %d, want 2", rc)
	}
}

func TestTakeWithSeveralCardsAsksWhichOne(t *testing.T) {
	fakeCardsDaemon(t, []helperipc.GPUCard{
		{Addr: "0000:01:00.0", State: helperipc.CardHost},
		{Addr: "0000:02:00.0", State: helperipc.CardHost},
		{Addr: "0000:03:00.0", State: helperipc.CardHeld},
	})
	var out, errb bytes.Buffer
	if rc := gpuTake(nil, &out, &errb); rc != 1 {
		t.Fatalf("rc = %d, want 1", rc)
	}
	for _, want := range []string{"0000:01:00.0", "0000:02:00.0", "Name the one"} {
		if !strings.Contains(errb.String(), want) {
			t.Fatalf("message %q lacks %q", errb.String(), want)
		}
	}
	if strings.Contains(errb.String(), "0000:03:00.0") {
		t.Fatalf("a card a VM holds was offered: %q", errb.String())
	}
}

func TestTakeRefusesAnUnsupportedCard(t *testing.T) {
	amd := helperipc.GPUCard{Addr: "0000:03:00.0", ID: "1002:73bf", Driver: "amdgpu", State: helperipc.CardUnsupported, Displays: []string{"DP-1"}}
	fakeCardsDaemon(t, []helperipc.GPUCard{amd})
	// -y answers the question about the monitor. It does not allow the card.
	for _, args := range [][]string{nil, {"-y"}, {amd.Addr}, {"-y", amd.Addr}} {
		var out, errb bytes.Buffer
		if rc := gpuTake(args, &out, &errb); rc != 1 || !strings.Contains(errb.String(), gpu.Needs) {
			t.Errorf("take %v: rc = %d, %q", args, rc, errb.String())
		}
	}
	if n := cardNote(amd); !strings.Contains(n, gpu.Needs) || strings.Contains(n, "gpu take") {
		t.Errorf("note %q", n)
	}
	if _, err := app.ChooseCard([]helperipc.GPUCard{amd}, amd.Addr); !errors.Is(err, app.ErrUnsupportedGPU) || !strings.Contains(err.Error(), "(AMD)") {
		t.Errorf("named card: %v", err)
	}
	// The supported card is the only choice, so it needs no name.
	nvidia := helperipc.GPUCard{Addr: "0000:01:00.0", ID: "10de:2484", Driver: "nvidia", State: helperipc.CardHost}
	if c, err := app.ChooseCard([]helperipc.GPUCard{nvidia, amd}, ""); err != nil || c.Addr != nvidia.Addr {
		t.Errorf("beside a supported card: %+v, %v", c, err)
	}
}

func TestGPUSetupNeedsASupportedCard(t *testing.T) {
	sys := t.TempDir()
	dir := filepath.Join(sys, "bus/pci/devices/0000:03:00.0")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]string{"vendor": "0x1002", "device": "0x73bf", "class": "0x030000"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var out, errb bytes.Buffer
	if rc := gpuSetupCmd([]string{"-y"}, gpu.Sysfs(sys), &out, &errb); rc != 1 || !strings.Contains(errb.String(), gpu.Needs) || out.Len() != 0 {
		t.Fatalf("rc = %d, %q %q", rc, out.String(), errb.String())
	}
	if err := refuseUnsupportedGPU(gpu.Sysfs(sys), "0000:03:00.0"); err == nil {
		t.Error("an import or a build took a card that VMs cannot use")
	}
	// The card can be in another host.
	if err := refuseUnsupportedGPU(gpu.Sysfs(sys), "auto", "", "0000:01:00.0"); err != nil {
		t.Error(err)
	}
}

func TestChooseCard(t *testing.T) {
	cards := []helperipc.GPUCard{{Addr: "0000:01:00.0"}, {Addr: "0000:02:00.0"}}
	if c, err := app.ChooseCard(cards, "0000:02:00.0"); err != nil || c.Addr != "0000:02:00.0" {
		t.Fatalf("named card: %v %v", c, err)
	}
	if _, err := app.ChooseCard(cards, "0000:09:00.0"); err == nil {
		t.Fatal("a card that is not a host card was accepted")
	}
	if c, err := app.ChooseCard(cards[:1], ""); err != nil || c.Addr != "0000:01:00.0" {
		t.Fatalf("only card: %v %v", c, err)
	}
	if _, err := app.ChooseCard(nil, ""); err == nil {
		t.Fatal("no cards was not an error")
	}
}

func TestGPUBusyOnlyForTheCardGiven(t *testing.T) {
	resp := &helperipc.Response{VMs: []helperipc.VMInfo{{Name: "llm", GPUs: []string{"0000:01:00.0"}}}}
	if app.GPUBusy(resp, "0000:02:00.0") != "" {
		t.Fatal("a VM on another card blocked give")
	}
	if app.GPUBusy(resp, "0000:01:00.0") == "" || app.GPUBusy(resp, "") == "" {
		t.Fatal("a VM holding the card did not block give")
	}
}

func TestGiveUsesOnlyUnitsForTheSelectedCard(t *testing.T) {
	active := []string{"scuro-gpu@0000:01:00.0.service", "scuro-gpu-reserve@0000:02:00.0.service"}
	if got := app.GPUGiveUnits(active, "0000:02:00.0"); !slices.Equal(got, active[1:2]) {
		t.Fatalf("return second card uses %v", got)
	}
	if got := app.GPUGiveUnits(active, "0000:03:00.0"); len(got) != 0 {
		t.Fatalf("return unclaimed card uses %v", got)
	}
	if got := app.GPUGiveUnits(active, ""); !slices.Equal(got, active) {
		t.Fatalf("return all cards uses %v", got)
	}
}

func TestCardNoteNamesTheMonitor(t *testing.T) {
	n := cardNote(helperipc.GPUCard{State: helperipc.CardHost, Displays: []string{"DP-1"}})
	if !strings.Contains(n, "DP-1") {
		t.Fatalf("note %q lacks the monitor", n)
	}
}

func TestReserveNeedsACardAndRejectsOtherArguments(t *testing.T) {
	var out, errb bytes.Buffer
	for _, args := range [][]string{nil, {"-y"}, {"not-an-address"}, {"0000:01:00.0", "0000:02:00.0"}} {
		if rc := gpuReserve("enable", args, &out, &errb); rc != 2 {
			t.Errorf("reserve %v: rc = %d, want 2", args, rc)
		}
	}
	if rc := gpuReserve("disable", []string{"-y", "0000:01:00.0"}, &out, &errb); rc != 2 {
		t.Errorf("unreserve -y: rc = %d, want 2", rc)
	}
}
