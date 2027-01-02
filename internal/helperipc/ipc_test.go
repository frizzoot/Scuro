package helperipc

import (
	"encoding/binary"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scuro/internal/proto"
)

func TestValidImageName(t *testing.T) {
	good := []string{"base", "gpu-nvidia", "a.b", "x_1", strings.Repeat("a", 64)}
	bad := []string{"", ".hidden", "../etc", "a/b", "a b", "A", "a\x00b", "a\n", "é", strings.Repeat("a", 65)}
	for _, s := range good {
		if !ValidImageName(s) {
			t.Errorf("%q refused", s)
		}
	}
	for _, s := range bad {
		if ValidImageName(s) {
			t.Errorf("%q accepted", s)
		}
	}
}

// serve answers one connection with fn, on a fresh socket.
func serve(t *testing.T, fn func(net.Conn)) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "h.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		fn(c)
	}()
	return sock
}

func TestCallRoundTrip(t *testing.T) {
	sock := serve(t, func(c net.Conn) {
		var req Request
		if err := proto.ReadMax(c, TypeRequest, &req, MaxFrame); err != nil || req.Op != OpList {
			return
		}
		proto.WriteMax(c, TypeResponse, Response{VMs: []VMInfo{{Name: "a"}}}, MaxFrame)
	})
	resp, err := Call(sock, Request{Op: OpList}, time.Second)
	if err != nil || len(resp.VMs) != 1 || resp.VMs[0].Name != "a" {
		t.Fatalf("got %+v, %v", resp, err)
	}
}

func TestOpenReturnsHelperError(t *testing.T) {
	sock := serve(t, func(c net.Conn) {
		var req Request
		proto.ReadMax(c, TypeRequest, &req, MaxFrame)
		proto.WriteMax(c, TypeResponse, Response{Error: "no"}, MaxFrame)
	})
	if c, _, err := Open(sock, Request{Op: OpList}, time.Second); err == nil || err.Error() != "no" {
		if c != nil {
			c.Close()
		}
		t.Fatalf("err = %v", err)
	}
}

// Anything wrong with the reply is an error, never a zero Response that a
// caller could read as success.
func TestCallRefusesBadReplies(t *testing.T) {
	big := make([]byte, 4)
	binary.BigEndian.PutUint32(big, MaxFrame+1)
	cases := map[string]func(net.Conn){
		"closed without reply": func(c net.Conn) {},
		"oversized frame":      func(c net.Conn) { c.Write(big) },
		"wrong type": func(c net.Conn) {
			proto.WriteMax(c, TypeRequest, Request{Op: OpList}, MaxFrame)
		},
		"unknown field": func(c net.Conn) {
			body := `{"evil":1}`
			buf := make([]byte, 5+len(body))
			binary.BigEndian.PutUint32(buf, uint32(len(body)+1))
			buf[4] = byte(TypeResponse)
			copy(buf[5:], body)
			c.Write(buf)
		},
		"truncated": func(c net.Conn) { c.Write([]byte{0, 0, 0, 9, byte(TypeResponse), '{'}) },
	}
	for name, fn := range cases {
		sock := serve(t, func(c net.Conn) {
			var req Request
			proto.ReadMax(c, TypeRequest, &req, MaxFrame)
			fn(c)
		})
		if resp, err := Call(sock, Request{Op: OpList}, time.Second); err == nil {
			t.Errorf("%s: accepted %+v", name, resp)
		}
	}
}

func TestCallNoSocket(t *testing.T) {
	if _, err := Call(filepath.Join(t.TempDir(), "none"), Request{Op: OpList}, time.Second); err == nil {
		t.Fatal("dialed a missing socket")
	}
}

func TestCallTimesOutOnSilentHelper(t *testing.T) {
	sock := serve(t, func(c net.Conn) { time.Sleep(2 * time.Second) })
	start := time.Now()
	if _, err := Call(sock, Request{Op: OpList}, 200*time.Millisecond); err == nil {
		t.Fatal("no error from a silent helper")
	}
	if time.Since(start) > time.Second {
		t.Fatal("did not time out")
	}
}

func TestPlainErrorDropsOnlyLeadingComponentNames(t *testing.T) {
	for in, want := range map[string]string{
		"helper: the policy of web does not allow this image": "the policy of web does not allow this image",
		"helper: vault: stop the VM first":                    "stop the VM first",
		"vault backup: age failed":                            "age failed",
		"vault backup metadata: trailing JSON":                "trailing JSON",
		"tpm: no device":                                      "no device",
		"vault:":                                              "vault:",
		"helper: ":                                            "helper: ",
		"stop the VM first: helper: busy":                     "stop the VM first: helper: busy",
		"policy: network.egress is not allowed":               "policy: network.egress is not allowed",
		"vaulted: not a component":                            "vaulted: not a component",
		"":                                                    "",
	} {
		if got := PlainError(in); got != want {
			t.Errorf("PlainError(%q) = %q, want %q", in, got, want)
		}
	}
}
