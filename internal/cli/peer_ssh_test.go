package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testPeerKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g"

func TestPeerSSHAllowWritesRestrictedLine(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	var out, errb bytes.Buffer
	if code := peerSSHAllow([]string{testPeerKey + " scuro-peer"}, &out, &errb); code != 0 {
		t.Fatalf("code %d: %s", code, errb.String())
	}
	path := filepath.Join(home, ".ssh", "authorized_keys")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := `restrict,command="/usr/local/bin/scuro peer bridge" ` + testPeerKey + " scuro-peer\n"
	if string(b) != want {
		t.Fatalf("authorized_keys = %q, want %q", b, want)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	// A second run changes nothing.
	out.Reset()
	if code := peerSSHAllow([]string{testPeerKey}, &out, &errb); code != 0 || !strings.Contains(out.String(), "already") {
		t.Fatalf("second run: %d %q", code, out.String())
	}
	if b2, _ := os.ReadFile(path); string(b2) != want {
		t.Fatalf("file changed: %q", b2)
	}
}

func TestPeerSSHAllowKeepsExistingKeys(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	path := filepath.Join(home, ".ssh", "authorized_keys")
	os.WriteFile(path, []byte("ssh-rsa AAAAB3 me@laptop"), 0o600) // no trailing newline
	var out, errb bytes.Buffer
	if code := peerSSHAllow([]string{testPeerKey}, &out, &errb); code != 0 {
		t.Fatalf("code %d: %s", code, errb.String())
	}
	b, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(b), "ssh-rsa AAAAB3 me@laptop\nrestrict,command=") {
		t.Fatalf("authorized_keys = %q", b)
	}
}

func TestPeerSSHAllowRefusesOptionsAndOtherKeys(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, in := range []string{
		"",
		"ssh-rsa AAAAB3NzaC1yc2E",
		`command="sh" ` + testPeerKey,
		testPeerKey + "\nssh-rsa AAAA",
		"restrict " + testPeerKey,
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g==",
	} {
		var out, errb bytes.Buffer
		if code := peerSSHAllow([]string{in}, &out, &errb); code == 0 {
			t.Errorf("accepted %q", in)
		}
	}
}

func TestPingHintForSSH(t *testing.T) {
	for msg, want := range map[string]string{
		"x (ssh: agent@h: Permission denied (publickey).)":                "ssh-allow",
		"x (ssh: connect to host h port 22: Connection refused)":          "ssh cannot reach",
		"this host has no ssh key for peers yet (run scuro peer ssh-key)": "ssh-key",
		"the ssh client is not installed (package openssh-client)":        "openssh-client",
	} {
		if h := pingHint(msg); !strings.Contains(h, want) {
			t.Errorf("pingHint(%q) = %q, want it to mention %q", msg, h, want)
		}
	}
}

func TestPairSocketIsPrivateAndSingle(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path, err := pairSocketPath()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := listenPairSocket(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket: %v %v", fi, err)
	}
	if fi, _ := os.Stat(filepath.Dir(path)); fi.Mode().Perm() != 0o700 {
		t.Errorf("directory mode %v", fi.Mode().Perm())
	}
	if _, err := listenPairSocket(path); err == nil || !strings.Contains(err.Error(), "already open") {
		t.Fatalf("second window: %v", err)
	}
}

func TestPairBridgeJoinsInputToTheWindow(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path, _ := pairSocketPath()
	var out, errb bytes.Buffer
	// No window open: it says how to open one.
	if rc := peerPairBridge(nil, strings.NewReader(""), &out, &errb); rc == 0 || !strings.Contains(errb.String(), "scuro peer pair") {
		t.Fatalf("no window: rc %d %q", rc, errb.String())
	}
	ln, err := listenPairSocket(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 5)
		io.ReadFull(c, buf)
		got <- string(buf)
		c.Write([]byte("back\n"))
	}()
	out.Reset()
	errb.Reset()
	if rc := peerPairBridge(nil, strings.NewReader("hello"), &out, &errb); rc != 0 {
		t.Fatalf("rc %d %q", rc, errb.String())
	}
	if s := <-got; s != "hello" || out.String() != "back\n" {
		t.Fatalf("window got %q, caller got %q", s, out.String())
	}
}

func TestPairFailed(t *testing.T) {
	for msg, want := range map[string][]string{
		"EOF (ssh: Host key verification failed.)":                     {"Error: Cannot log in to the other host: Host key verification failed\n", "ssh me@192.0.2.24", "fingerprint"},
		"EOF (ssh: me@192.0.2.24: Permission denied (publickey).)":     {"Permission denied (publickey)\n", "Check that this works: ssh me@192.0.2.24"},
		"EOF (ssh: " + noPairing + ". Start it with: scuro peer pair)": {"Error: No pairing is waiting on the other host\n", "Run scuro peer pair there, as the user in ssh://me@192.0.2.24"},
		"EOF (ssh: sh: 1: scuro: not found)":                           {"Error: The connection ended before the pairing began: sh: 1: scuro: not found\n"},
		"the code does not match":                                      {"Error: The code does not match\n"},
	} {
		var b bytes.Buffer
		pairFailed(&b, "ssh://me@192.0.2.24", msg)
		for _, w := range want {
			if !strings.Contains(b.String(), w) {
				t.Errorf("%q: %q does not contain %q", msg, b.String(), w)
			}
		}
		if login := strings.Contains(b.String(), "Cannot log in"); login != (strings.Contains(msg, "denied") || strings.Contains(msg, "Host key")) {
			t.Errorf("%q: %q", msg, b.String())
		}
	}
}
