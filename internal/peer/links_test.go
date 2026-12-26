package peer

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLiveLinksRevokeExactKeys(t *testing.T) {
	for _, change := range []string{"remove", "rebind", "damaged", "unsafe", "missing"} {
		t.Run(change, func(t *testing.T) {
			dir := t.TempDir()
			fp := strings.Repeat("ab", 32)
			st := &Store{Version: storeVersion, Peers: []Peer{{Name: "lab", Fingerprint: fp}}}
			if err := st.Save(dir); err != nil {
				t.Fatal(err)
			}
			links := NewLinks(dir)
			a, b := net.Pipe()
			defer b.Close()
			c, err := links.Track(a, "lab", fp)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			// An address update keeps the pinned identity and existing stream.
			st.Peers[0].Address = "127.0.0.1:7747"
			if err := st.Save(dir); err != nil {
				t.Fatal(err)
			}
			if err := links.Refresh(); err != nil {
				t.Fatal(err)
			}
			if len(links.live) != 1 {
				t.Fatal("address update revoked a valid key")
			}
			switch change {
			case "remove":
				st.Peers = nil
				st.Save(dir)
			case "rebind":
				st.Peers[0].Fingerprint = strings.Repeat("cd", 32)
				st.Save(dir)
			case "damaged":
				os.WriteFile(filepath.Join(dir, StoreFile), []byte("{"), 0o644)
			case "unsafe":
				os.Chmod(filepath.Join(dir, StoreFile), 0o666)
			case "missing":
				os.Remove(filepath.Join(dir, StoreFile))
			}
			links.Refresh()
			b.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := b.Read(make([]byte, 1)); err == nil {
				t.Fatal("revoked connection still open")
			} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatal("revoked connection not closed")
			}
			a2, b2 := net.Pipe()
			defer b2.Close()
			if c, err := links.Track(a2, "lab", fp); err == nil {
				c.Close()
				t.Fatal("old pin accepted during setup")
			}
		})
	}
}

func TestLiveTLSLinkRevocation(t *testing.T) {
	for _, carrier := range []string{"tcp", "ssh"} {
		t.Run(carrier, func(t *testing.T) {
			srv, dir := newID(t)
			cli, _ := newID(t)
			st := &Store{Version: storeVersion, Peers: []Peer{{Name: "client", Fingerprint: cli.Fingerprint()}}}
			if err := st.Save(dir); err != nil {
				t.Fatal(err)
			}
			links := NewLinks(dir)
			handle := func(c net.Conn, name, fp string, q Request, reply func(string, []byte) error) {
				c, err := links.Track(c, name, fp)
				if err != nil {
					return
				}
				defer c.Close()
				if err := reply(CodeOK, nil); err != nil {
					return
				}
				io.Copy(c, c)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			p := Peer{Name: "server", Fingerprint: srv.Fingerprint()}
			if carrier == "ssh" {
				sock := sshServer(t, srv, dir, handle)
				useFakeSSH(t, sock)
				p.Address = "ssh://user@localhost"
			} else {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				p.Address = ln.Addr().String()
				go Serve(ctx, ln, srv, dir, "server", func(string, ...any) {}, handle)
			}
			c, _, err := Connect(ctx, cli, p, Request{From: "app", VM: "web", Port: 80})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err = c.Write([]byte("probe")); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 5)
			if _, err = io.ReadFull(c, b); err != nil || string(b) != "probe" {
				t.Fatalf("echo: %q %v", b, err)
			}
			st.Peers = nil
			if err = st.Save(dir); err != nil {
				t.Fatal(err)
			}
			if err = links.Refresh(); err != nil {
				t.Fatal(err)
			}
			if _, err = c.Read(b); err == nil {
				t.Fatal("stream survived revocation")
			} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatal("stream not closed")
			}
			if _, err = Ping(ctx, cli, p); err == nil {
				t.Fatal("new connection survived revocation")
			}
		})
	}
}
