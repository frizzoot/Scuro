package peer

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestMain lets the test binary stand in for the ssh client: with
// SCURO_TEST_SSH set it behaves like `ssh ... scuro peer bridge`.
func TestMain(m *testing.M) {
	switch mode := os.Getenv("SCURO_TEST_SSH"); {
	case mode == "":
		os.Exit(m.Run())
	case mode == "stall":
		time.Sleep(time.Hour)
		os.Exit(0)
	case mode == "deny":
		os.Stderr.WriteString("Warning: noise\nagent@host: Permission denied (publickey).\n")
		os.Exit(255)
	default: // a unix socket to bridge to
		c, err := net.Dial("unix", mode)
		if err != nil {
			os.Exit(1)
		}
		done := make(chan struct{}, 2)
		go func() { io.Copy(c, os.Stdin); done <- struct{}{} }()
		go func() { io.Copy(os.Stdout, c); done <- struct{}{} }()
		<-done
		os.Exit(0)
	}
}

func useFakeSSH(t *testing.T, mode string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(key, []byte("not a real key"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := SSH
	SSH = SSHConfig{Bin: exe, KeyPath: key, Env: []string{"SCURO_TEST_SSH=" + mode}}
	t.Cleanup(func() { SSH = old })
}

func TestParseSSH(t *testing.T) {
	good := map[string]SSHTarget{
		"ssh://admin@10.0.0.21":        {User: "admin", Host: "10.0.0.21"},
		"ssh://agent@host.lan:2222":    {User: "agent", Host: "host.lan", Port: "2222"},
		"ssh://alex@[fe80::1]:22":      {User: "alex", Host: "fe80::1", Port: "22"},
		"ssh://svc_user-1@example.org": {User: "svc_user-1", Host: "example.org"},
		"ssh://a@my_alias":             {User: "a", Host: "my_alias"},
		"ssh://a@host.lan.":            {User: "a", Host: "host.lan."},
		"ssh://a@[fe80::1%25eth0]":     {User: "a", Host: "fe80::1%eth0"},
	}
	for in, want := range good {
		got, err := ParseSSH(in)
		if err != nil || got != want {
			t.Errorf("ParseSSH(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "10.0.0.21:22", "ssh://10.0.0.21", "ssh://@host", "ssh://-oProxyCommand=x@host",
		"ssh://a@-host", "ssh://a:pw@host", "ssh://a@host/path", "ssh://a@host?x=1", "ssh://a@host:0",
		"ssh://a@host:99999", "ssh://a@host:22x", "http://a@host", "ssh://a b@host",
		"ssh://a@h;id", "ssh://a@h%3Bid", "ssh://a@$(id)", "ssh://a@h%60id%60", "ssh://a@h%26id", "ssh://a@h%0aid", "ssh://a@h%25h",
		"ssh://a@h%7Cid", "ssh://a@h'x", "ssh://a@a..b", "ssh://a@.", "ssh://a@h.-x", "ssh://a@höst", "ssh://a@[fe80::1%25-x]",
		"ssh://a@[fe80::1%25a%20b]", "ssh://a@" + strings.Repeat("a", 64), "ssh://a@" + strings.Repeat("a.", 127) + "b",
	} {
		if _, err := ParseSSH(in); err == nil {
			t.Errorf("ParseSSH(%q) was accepted", in)
		}
	}
}

func TestSSHArgsKeepHostLast(t *testing.T) {
	a := SSHConfig{KeyPath: "/k"}.args(SSHTarget{User: "u", Host: "h", Port: "2200"})
	if n := len(a); a[n-3] != "--" || a[n-2] != "h" {
		t.Fatalf("host must follow --: %v", a)
	}
	if !strings.Contains(strings.Join(a, " "), "-p 2200") || !strings.Contains(strings.Join(a, " "), "-F /dev/null") {
		t.Fatalf("unexpected args: %v", a)
	}
}

// sshServer serves peer links on a unix socket, as the daemon does for the
// bridge, and returns the socket path.
func sshServer(t *testing.T, srv *Identity, dir string, handle Handler) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "p.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				ServeConn(ctx, c, srv, dir, "bridged", func(string, ...any) {}, handle)
			}()
		}
	}()
	return sock
}

func TestSSHCarrierPingAndConnect(t *testing.T) {
	srv, _ := newID(t)
	cli, _ := newID(t)
	dir := t.TempDir()
	st, _ := LoadStore(dir)
	if err := st.Add(Peer{Name: "c", Fingerprint: cli.Fingerprint(), PairedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(dir); err != nil {
		t.Fatal(err)
	}
	sock := sshServer(t, srv, dir, func(c net.Conn, from, fingerprint string, req Request, reply func(string, []byte) error) {
		reply(CodeOK, nil)
		io.Copy(c, c) // echo
	})
	useFakeSSH(t, sock)
	p := Peer{Name: "s", Address: "ssh://agent@127.0.0.1", Fingerprint: srv.Fingerprint()}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	host, err := Ping(ctx, cli, p)
	if err != nil || host != "bridged" {
		t.Fatalf("Ping = %q, %v", host, err)
	}
	c, rep, err := Connect(ctx, cli, p, Request{From: "a", VM: "b", Port: 80})
	if err != nil || rep.Code != CodeOK {
		t.Fatalf("Connect = %+v, %v", rep, err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 6)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hello\n" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
}

func TestSSHCarrierWrongKeyRefused(t *testing.T) {
	srv, _ := newID(t)
	other, _ := newID(t)
	cli, _ := newID(t)
	dir := t.TempDir()
	st, _ := LoadStore(dir)
	st.Add(Peer{Name: "c", Fingerprint: cli.Fingerprint(), PairedAt: time.Now().UTC()})
	st.Save(dir)
	sock := sshServer(t, srv, dir, nil)
	useFakeSSH(t, sock)
	// The address answers, but with a key the caller did not pair with.
	p := Peer{Name: "s", Address: "ssh://agent@127.0.0.1", Fingerprint: other.Fingerprint()}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := Ping(ctx, cli, p); err == nil {
		t.Fatal("ping worked against a host with an unpaired key")
	}
}

func TestSSHCarrierShowsWhySSHFailed(t *testing.T) {
	cli, _ := newID(t)
	useFakeSSH(t, "deny")
	p := Peer{Name: "s", Address: "ssh://agent@127.0.0.1", Fingerprint: strings.Repeat("ab", 32)}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := Ping(ctx, cli, p)
	if err == nil || !strings.Contains(err.Error(), "Permission denied (publickey)") {
		t.Fatalf("error = %v", err)
	}
}

func TestSSHCarrierNeedsKey(t *testing.T) {
	cli, _ := newID(t)
	old := SSH
	defer func() { SSH = old }()
	SSH = SSHConfig{Bin: "ssh", KeyPath: filepath.Join(t.TempDir(), "missing")}
	p := Peer{Name: "s", Address: "ssh://agent@127.0.0.1", Fingerprint: strings.Repeat("ab", 32)}
	if _, err := Ping(context.Background(), cli, p); err == nil || !strings.Contains(err.Error(), "ssh key") {
		t.Fatalf("error = %v", err)
	}
}

func TestStoreAcceptsSSHAddress(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	st := &Store{Version: storeVersion}
	if err := st.Add(Peer{Name: "a", Address: "ssh://u@h", Fingerprint: fp}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetAddress("a", "10.0.0.1:7747"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetAddress("a", "ssh://nouser"); err == nil {
		t.Fatal("bad ssh address accepted")
	}
	if p, _ := st.Find("a"); p.Address != "10.0.0.1:7747" {
		t.Fatalf("address changed on a refused update: %q", p.Address)
	}
	if err := st.SetAddress("nope", "h:1"); err == nil {
		t.Fatal("unknown peer accepted")
	}
}

func TestStretchDependsOnCodeAndSession(t *testing.T) {
	a, _ := stretch("K7QM2-XPD7R", []byte("session-one"))
	b, _ := stretch("k7qm2xpd7r", []byte("session-one"))
	c, _ := stretch("K7QM2-XPD7S", []byte("session-one"))
	d, _ := stretch("K7QM2-XPD7R", []byte("session-two"))
	if string(a) != string(b) {
		t.Error("the same code in another spelling gave another key")
	}
	if string(a) == string(c) || string(a) == string(d) {
		t.Error("a different code or session gave the same key")
	}
}

func TestPairOverSSHChannelSwapsKeys(t *testing.T) {
	// The called host waits on a unix socket, as `scuro peer pair` does; the
	// fake ssh joins the caller's connection to it.
	sock := filepath.Join(t.TempDir(), "pair.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	useFakeSSH(t, sock)
	endsL, _ := ends(t)
	endsD, _ := ends(t)
	const keyL = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g"
	const keyD = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBAREhMUFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0u"
	endsL.SSHKey, endsD.SSHKey = keyL, keyD
	code, _ := NewCode()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	type res struct {
		info Info
		err  error
	}
	listened := make(chan res, 1)
	go func() {
		i, err := Listen(ctx, ln, endsL, code, "called", 0, func(Info) bool { return true })
		listened <- res{i, err}
	}()
	conn, err := DialUserSSH("ssh://agent@127.0.0.1", "/usr/local/bin/scuro peer pair-bridge")
	if err != nil {
		t.Fatal(err)
	}
	di, err := DialConn(ctx, conn, 30*time.Second, endsD, code, "caller", 0, func(Info) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	lr := <-listened
	if lr.err != nil {
		t.Fatal(lr.err)
	}
	if di.SSHKey != keyL || lr.info.SSHKey != keyD {
		t.Fatalf("keys: dialer got %q, listener got %q", di.SSHKey, lr.info.SSHKey)
	}
	if di.SAS != lr.info.SAS {
		t.Fatalf("check digits differ: %q %q", di.SAS, lr.info.SAS)
	}
}

func TestPairOverSSHRefusedExplainsWhy(t *testing.T) {
	useFakeSSH(t, "deny")
	endsD, _ := ends(t)
	conn, err := DialUserSSH("ssh://agent@127.0.0.1", "x")
	if err != nil {
		t.Fatal(err)
	}
	_, err = DialConn(context.Background(), conn, 10*time.Second, endsD, "AAAAA-AAAAA", "h", 0, func(Info) bool { return true })
	if err == nil || !strings.Contains(err.Error(), "Permission denied") {
		t.Fatalf("error = %v", err)
	}
}

func TestSSHKeyValidation(t *testing.T) {
	good := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g"
	if !ValidSSHKey(good) {
		t.Fatal("a good key was refused")
	}
	for _, bad := range []string{"", good + " comment", "command=\"x\" " + good, good + "\nssh-rsa AAAA", "ssh-rsa AAAAB3NzaC1yc2E"} {
		if ValidSSHKey(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestSSHWriteDeadlineIndependentOfReadDeadline(t *testing.T) {
	useFakeSSH(t, "stall")
	c, err := dialSSH("ssh://user@localhost")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err = c.SetWriteDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if err = c.SetReadDeadline(time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := c.Write(make([]byte, 1<<20)); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("write deadline: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("write deadline lost when read deadline changed")
	}
}

func TestSSHConnectCancellationAfterHandshake(t *testing.T) {
	srv, dir := newID(t)
	cli, _ := newID(t)
	st := &Store{Version: storeVersion, Peers: []Peer{{Name: "client", Fingerprint: cli.Fingerprint()}}}
	if err := st.Save(dir); err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	sock := sshServer(t, srv, dir, func(net.Conn, string, string, Request, func(string, []byte) error) { close(ready); <-release })
	useFakeSSH(t, sock)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		c, _, err := Connect(ctx, cli, Peer{Name: "server", Address: "ssh://user@localhost", Fingerprint: srv.Fingerprint()}, Request{From: "app", VM: "web", Port: 80})
		if c != nil {
			c.Close()
		}
		done <- err
	}()
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("handshake not ready")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled connect succeeded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("canceled connect remained blocked")
	}
}
