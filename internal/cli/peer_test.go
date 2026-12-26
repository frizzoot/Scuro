package cli

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/channelkey"
	"scuro/internal/helperipc"
	"scuro/internal/peer"
)

func TestPeerStoreCommandRequiresAdministrator(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("administrator process")
	}
	var out, errb bytes.Buffer
	if rc := peerStoreCmd([]string{"add", t.TempDir(), "lab", "", strings.Repeat("ab", 32)}, &out, &errb); rc == 0 || !strings.Contains(errb.String(), "administrator") {
		t.Fatalf("unprivileged store update: %d %s", rc, errb.String())
	}
}

func TestDashboardRemoteRoutesDoNotClaimRemoteHealth(t *testing.T) {
	rows := app.BuildRoutes([]helperipc.VMNet{{Name: "app", Running: true, Remote: []helperipc.NetRemote{{Peer: "lab", VM: "web", Port: 80}}}, {Name: "web", Running: true, Listen: []helperipc.NetListen{{Port: 80, From: []string{"lab/app"}}}}})
	if len(rows) != 2 {
		t.Fatalf("remote routes hidden: %+v", rows)
	}
	for _, row := range rows {
		if row.Status != app.StatusRemote || row.Note == "" {
			t.Fatalf("remote health guessed: %+v", row)
		}
	}
}

func TestPairingWillNotUseAnUnprivilegedIdentity(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires unprivileged caller")
	}
	dir := t.TempDir()
	t.Setenv("SCURO_PEER_DIR", dir)
	if err := peer.PublishIdentity(dir, make([]byte, channelkey.PublicKeySize)); err != nil {
		t.Fatal(err)
	}
	if _, err := app.HostKey(); err == nil || !strings.Contains(err.Error(), "root-owned") {
		t.Fatalf("pairing did not enforce independent identity ownership: %v", err)
	}
}

func TestPeersAreReachedOverSSHOnly(t *testing.T) {
	t.Setenv("SCURO_PEER_DIR", t.TempDir())
	for _, args := range [][]string{
		{"add", "10.0.0.2"},
		{"add", "10.0.0.2:7748"},
		{"via", "lab", "10.0.0.2:7747"},
	} {
		var out, errb bytes.Buffer
		if rc := peerCmd(args, strings.NewReader(""), &out, &errb); rc != 2 || !strings.Contains(errb.String(), "ssh://USER@HOST") {
			t.Errorf("%v: rc=%d %s", args, rc, errb.String())
		}
	}
	var out, errb bytes.Buffer
	if rc := peerCmd([]string{"pair", "-listen", ":7748"}, strings.NewReader(""), &out, &errb); rc != 2 {
		t.Errorf("pair -listen still exists: rc=%d", rc)
	}
}
