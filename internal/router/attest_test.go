package router

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"scuro/internal/agent"
	"scuro/internal/chansec"
	"scuro/internal/tpm"
	"scuro/internal/vsock"
)

// softTPM starts swtpm with a raw command socket, or skips.
func softTPM(t *testing.T) *tpm.TPM {
	t.Helper()
	bin, err := exec.LookPath("swtpm")
	if err != nil {
		t.Skip("swtpm not installed")
	}
	dir := t.TempDir()
	sock := filepath.Join(dir, "data.sock")
	cmd := exec.Command(bin, "socket", "--tpm2", "--tpmstate", "dir="+dir,
		"--server", "type=unixio,path="+sock, "--ctrl", "type=unixio,path="+filepath.Join(dir, "ctrl.sock"), "--flags", "not-need-init")
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	var c net.Conn
	for i := 0; i < 100; i++ {
		if c, err = net.Dial("unix", sock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	tp := tpm.New(c)
	if err := tp.Startup(); err != nil {
		t.Fatal(err)
	}
	return tp
}

// TestAttestEndToEnd runs the real agent and router code against a software
// TPM: the agent enrolls its attestation key, measures, and the router checks
// a fresh quote.
func TestAttestEndToEnd(t *testing.T) {
	h := newSecureHarness(t)
	tp := softTPM(t)
	m, err := agent.NewMeasurer(tp)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := agent.NewChannel(chansec.PinKey(h.routerID.Public))
	if err != nil {
		t.Fatal(err)
	}
	ch.AK = m.AKPub
	vm := h.vms["gpu"]

	// Before enrollment there is no key to check a quote with.
	if _, err := h.r.Attest("gpu", ""); err == nil {
		t.Fatal("attest without an enrolled key must fail")
	}
	g, rr := tcpPair(t)
	go h.r.Enroll(rr, vm)
	if err := ch.Enroll(func() (net.Conn, error) { return g, nil }, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100 && vm.AK() == nil; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if vm.AK() == nil {
		t.Fatal("router did not pin the attestation key")
	}

	for _, e := range [][2]string{{agent.EventCmdline, "root=/dev/dm-0 ro"}, {agent.EventStart, "/usr/bin/curl"}} {
		if err := m.Measure(e[0], e[1]); err != nil {
			t.Fatal(err)
		}
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go agent.ServeInbound(l, func(net.Conn) uint32 { return vsock.CIDHost }, ch, nil, m)
	h.r.DialVM = func(_ context.Context, _ uint32) (net.Conn, error) { return net.Dial("tcp", l.Addr().String()) }

	a, err := h.r.Attest("gpu", "")
	if err != nil {
		t.Fatal(err)
	}
	if !a.Verified || len(a.Events) != 2 || a.Events[1].Name != agent.EventStart {
		t.Fatalf("genuine VM not verified: %+v", a)
	}

	// Rebuild only the router's VM state. The live agent, its channel key,
	// software TPM and measured PCR remain unchanged across this boundary.
	vm.HasTPM = true
	data := captureRuntime(t, vm)
	vm, _, _, err = RestoreRuntime(runtimeInfo(vm), *data)
	if err != nil {
		t.Fatal(err)
	}
	h.vms["gpu"] = vm
	a, err = h.r.Attest("gpu", "")
	if err != nil || !a.Verified {
		t.Fatalf("restored attestation identity failed: %+v %v", a, err)
	}

	// Something extended into the PCR that the log does not show (a guest
	// root trying to hide what it did, say) breaks the check.
	tp.Extend(tpm.PCR, tpm.Event{Name: "hidden", Value: "x"}.Digest())
	a, err = h.r.Attest("gpu", "")
	if err != nil || a.Verified || a.Problem == "" {
		t.Fatalf("hidden measurement not caught: %+v %v", a, err)
	}

	// A second, different attestation key is never pinned over the first.
	if vm.pinAK([]byte("other")) {
		t.Error("a second attestation key replaced the first")
	}
}
