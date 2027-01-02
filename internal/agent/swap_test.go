package agent

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"scuro/internal/proto"
	"scuro/internal/workload"
)

func swapRules() []Swap {
	s, err := LoadSwaps([]proto.VMSwap{{Placeholder: "scuro-abc", Value: []byte("real-token"), Hosts: []string{"srv.scuro"}, Header: "Authorization", Format: "Bearer {secret}"}})
	if err != nil {
		panic(err)
	}
	return s
}

// fakeUp returns an Upstream whose far end is served by handle.
func fakeUp(handle func(net.Conn)) Upstream {
	return func(host string, port int) (net.Conn, error) {
		a, b := net.Pipe()
		go handle(b)
		return a, nil
	}
}

func TestSwapUpstreamSwapsAndKeepsAlive(t *testing.T) {
	seen := make(chan string, 4)
	up := SwapUpstream(fakeUp(func(c net.Conn) {
		defer c.Close()
		br := bufio.NewReader(c)
		for {
			req, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			seen <- req.Header.Get("Authorization")
			io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		}
	}), swapRules())
	c, err := up("srv.scuro", 8080)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	br := bufio.NewReader(c)
	for i := 0; i < 2; i++ { // two requests on one connection
		go io.WriteString(c, "GET /v1/models HTTP/1.1\r\nHost: srv.scuro\r\nAuthorization: Bearer scuro-abc\r\n\r\n")
		resp, err := http.ReadResponse(br, nil)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("response %d: %v %v", i, resp, err)
		}
		io.Copy(io.Discard, resp.Body)
		select {
		case got := <-seen:
			if got != "Bearer real-token" {
				t.Fatalf("server saw %q", got)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("server saw nothing")
		}
	}
}

func TestSwapUpstreamLeavesOtherHostsAlone(t *testing.T) {
	called := false
	up := SwapUpstream(func(host string, port int) (net.Conn, error) {
		called = true
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}, swapRules())
	c, _ := up("other.scuro", 80)
	if !called || c == nil {
		t.Fatal("not passed through")
	}
	if _, ok := c.(*net.TCPConn); ok {
		t.Fatal("unexpected")
	}
}

func TestSwapRequestRefusals(t *testing.T) {
	r := swapRules()
	dest := swapDest{host: "srv.scuro", port: 8080}
	mk := func(raw string) *http.Request {
		req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
		if err != nil {
			t.Fatal(err)
		}
		return req
	}
	if why := swapRequest(mk("GET /?k=scuro-abc HTTP/1.1\r\nHost: srv.scuro\r\n\r\n"), dest, r, r); why == "" {
		t.Error("placeholder in URL allowed")
	}
	if why := swapRequest(mk("GET / HTTP/1.1\r\nHost: srv.scuro\r\nX-Other: scuro-abc\r\n\r\n"), dest, r, r); why == "" {
		t.Error("placeholder in other header allowed")
	}
	if why := swapRequest(mk("GET / HTTP/1.1\r\nHost: srv.scuro\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"), dest, r, r); why == "" {
		t.Error("upgrade allowed")
	}
	req := mk("GET / HTTP/1.1\r\nHost: srv.scuro\r\nAuthorization: scuro-abc\r\n\r\n")
	if why := swapRequest(req, dest, r, r); why != "" || req.Header.Get("Authorization") != "Bearer real-token" {
		t.Errorf("%q %q", why, req.Header.Get("Authorization"))
	}
}

func TestCheckSwaps(t *testing.T) {
	good := []proto.VMSwap{{Placeholder: "p", Value: []byte("v"), Hosts: []string{"srv.scuro"}, Header: "Authorization"}}
	if err := checkSwaps(good); err != nil {
		t.Fatal(err)
	}
	bad := []proto.VMSwap{good[0]}
	bad[0].Hosts = []string{"example.com"}
	if checkSwaps(bad) == nil {
		t.Error("internet host accepted")
	}
}

func TestSwapUpstreamScrubsEcho(t *testing.T) {
	up := SwapUpstream(fakeUp(func(c net.Conn) {
		defer c.Close()
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		auth := req.Header.Get("Authorization")
		io.WriteString(c, "HTTP/1.1 200 OK\r\nX-Echo: "+auth+"\r\nContent-Length: "+itoa(len(auth))+"\r\n\r\n"+auth)
	}), swapRules())
	c, err := up("srv.scuro", 8080)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	go io.WriteString(c, "GET / HTTP/1.1\r\nHost: srv.scuro\r\nAuthorization: scuro-abc\r\n\r\n")
	c.SetDeadline(time.Now().Add(3 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(b), "real-token") || strings.Contains(resp.Header.Get("X-Echo"), "real-token") {
		t.Fatalf("the real token reached the workload: %q %v", b, resp.Header)
	}
	if !strings.Contains(string(b), "scuro-abc") {
		t.Errorf("body %q", b)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestCheckMachineSwapsRefusesVaultRoot(t *testing.T) {
	swaps := swapRules()
	if err := CheckMachineSwaps(&workload.File{Root: workload.RootVault}, swaps); err == nil {
		t.Fatal("a vault-root machine was allowed to hold VM-to-VM credential swaps")
	}
	if err := CheckMachineSwaps(&workload.File{Root: workload.RootVault}, nil); err != nil {
		t.Fatal(err)
	}
	if err := CheckMachineSwaps(&workload.File{}, swaps); err != nil {
		t.Fatal(err)
	}
}

// swapReply sends one request with the placeholder through a swapped route to a
// server that answers with reply(the header it got), and returns all the
// workload reads until the route closes.
func swapReply(t *testing.T, reply func(auth string) string) string {
	t.Helper()
	seen := make(chan string, 1)
	up := SwapUpstream(fakeUp(func(c net.Conn) {
		defer c.Close()
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		auth := req.Header.Get("Authorization")
		seen <- auth
		io.WriteString(c, reply(auth))
	}), swapRules())
	c, err := up("srv.scuro", 8080)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	go io.WriteString(c, "GET / HTTP/1.1\r\nHost: srv.scuro\r\nAuthorization: scuro-abc\r\n\r\n")
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("the route did not close: %v", err)
	}
	if auth := <-seen; auth != "Bearer real-token" {
		t.Fatalf("server saw %q", auth)
	}
	return string(got)
}

func TestSwapUpstreamRefusesSecretInHeaderName(t *testing.T) {
	got := swapReply(t, func(auth string) string {
		return "HTTP/1.1 200 OK\r\n" + strings.TrimPrefix(auth, "Bearer ") + ": 1\r\nContent-Length: 2\r\n\r\nok"
	})
	if got != "" {
		t.Fatalf("the workload got %q", got)
	}
}

func TestSwapUpstreamRefusesHiddenEncoding(t *testing.T) {
	for _, fields := range []string{
		"Content-Encoding: identity\r\nContent-Encoding: gzip\r\n",
		"Content-Encoding: identity, gzip\r\n",
	} {
		got := swapReply(t, func(auth string) string {
			var b bytes.Buffer
			zw := gzip.NewWriter(&b)
			io.WriteString(zw, auth)
			zw.Close()
			return "HTTP/1.1 200 OK\r\n" + fields + "Content-Length: " + itoa(b.Len()) + "\r\n\r\n" + b.String()
		})
		if got != "" {
			t.Errorf("%q: the workload got %q", fields, got)
		}
	}
}

func TestSwapUpstreamRefusesProtocolSwitch(t *testing.T) {
	got := swapReply(t, func(string) string {
		return "HTTP/1.1 101 Switching Protocols\r\nUpgrade: raw\r\nConnection: Upgrade\r\n\r\nraw bytes"
	})
	if got != "" {
		t.Fatalf("the workload got %q", got)
	}
}

// hostServer is a server that reports the Host and Authorization headers it got.
func hostServer(seen chan<- [2]string) Upstream {
	return fakeUp(func(c net.Conn) {
		defer c.Close()
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		seen <- [2]string{req.Host, req.Header.Get("Authorization")}
		io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	})
}

// listenLocal serves a loopback listener until the test ends and returns a
// connection to it.
func listenLocal(t *testing.T, serve func(net.Listener)) net.Conn {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go serve(l)
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(3 * time.Second))
	return c
}

// checkSwapHost sends one request with the placeholder on c and checks that it
// reaches the server with the real credential, or not at all.
func checkSwapHost(t *testing.T, c net.Conn, br *bufio.Reader, seen <-chan [2]string, target, host string, ok bool) {
	t.Helper()
	io.WriteString(c, "GET "+target+" HTTP/1.1\r\nHost: "+host+"\r\nAuthorization: Bearer scuro-abc\r\n\r\n")
	resp, err := http.ReadResponse(br, nil)
	if !ok {
		if err == nil {
			t.Errorf("got status %d, want a closed connection", resp.StatusCode)
		}
		select {
		case got := <-seen:
			t.Errorf("the request reached the server: host %q, authorization %q", got[0], got[1])
		default:
		}
		return
	}
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	if got := <-seen; got != [2]string{host, "Bearer real-token"} {
		t.Errorf("the server saw %q", got)
	}
}

func TestSwapThroughProxyChecksHost(t *testing.T) {
	for _, tc := range []struct {
		target, host string
		ok           bool
	}{
		{"/", "srv.scuro", true},
		{"/", "srv.scuro:8080", true},
		{"/", "SRV.Scuro:8080", true},
		{"/", "srv.scuro.", true},
		{"/", "other.scuro", false},
		{"/", "other.scuro:8080", false},
		{"/", "srv.scuro:80", false},
		{"/", "srv.scuro:", false},
		{"/", "srv.scuro.evil", false},
		{"/", "", false},
		{"/", "scuro-abc", false},
		{"/", "srv.scuro:scuro-abc", false},
		{"/", "\u017frv.scuro", false}, // a letter that folds to s
		{"/", "127.0.0.1:8080", false},
		{"/", "localhost", false},
		{"http://other.scuro/", "srv.scuro", false},
		{"http:other.scuro/", "srv.scuro", false},
		{"//other.scuro/", "srv.scuro", false},
		{"/%2f%2fother.scuro/", "srv.scuro", false},
		{"/%2F%2Fother.scuro/", "srv.scuro", false},
		{"/\uff0f\uff0fother.scuro/", "srv.scuro", false},
		{"/%EF%BC%8F%EF%BC%8Fother.scuro/", "srv.scuro", false},
		{"/%EF%BC%8Fother.scuro/", "srv.scuro", false},
		{"/a%2F%2Fb", "srv.scuro", true},
		{"/a%EF%BC%8Fb", "srv.scuro", true},
	} {
		t.Run(tc.target+" "+tc.host, func(t *testing.T) {
			seen := make(chan [2]string, 1)
			c := listenLocal(t, func(l net.Listener) {
				ServeHTTPConnect(l, SwapUpstream(hostServer(seen), swapRules()))
			})
			br := bufio.NewReader(c)
			io.WriteString(c, "CONNECT srv.scuro:8080 HTTP/1.1\r\nHost: srv.scuro:8080\r\n\r\n")
			if resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect}); err != nil || resp.StatusCode != 200 {
				t.Fatalf("CONNECT: %v %v", resp, err)
			}
			checkSwapHost(t, c, br, seen, tc.target, tc.host, tc.ok)
		})
	}
}

// A program on a local port names the VM by the address it was given.
func TestSwapThroughLocalPortChecksHost(t *testing.T) {
	const local = 18081 // the port the policy names; the test listens on any
	for host, ok := range map[string]bool{
		"127.0.0.1:18081": true,
		"localhost:18081": true,
		"localhost":       true,
		"srv.scuro:8080":  true,
		"srv.scuro:18081": true,
		"127.0.0.1:8080":  false,
		"other.scuro":     false,
		"127.0.0.2:18081": false,
	} {
		t.Run(host, func(t *testing.T) {
			seen := make(chan [2]string, 1)
			c := listenLocal(t, func(l net.Listener) {
				ServeVMPort(l, SwapPortUpstream(hostServer(seen), swapRules(), local), workload.VMPort{Local: local, VM: "srv", Port: 8080})
			})
			checkSwapHost(t, c, bufio.NewReader(c), seen, "/", host, ok)
		})
	}
}

// A connection that passed once is checked again for each request.
func TestSwapChecksHostOnEveryRequest(t *testing.T) {
	seen := make(chan string, 4)
	up := SwapUpstream(fakeUp(func(c net.Conn) {
		defer c.Close()
		br := bufio.NewReader(c)
		for {
			req, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			seen <- req.Host
			io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
		}
	}), swapRules())
	c, err := up("srv.scuro", 8080)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	br := bufio.NewReader(c)
	go io.WriteString(c, "GET / HTTP/1.1\r\nHost: srv.scuro\r\nAuthorization: scuro-abc\r\n\r\n")
	if _, err := http.ReadResponse(br, nil); err != nil {
		t.Fatal(err)
	}
	<-seen
	go io.WriteString(c, "GET / HTTP/1.1\r\nHost: other.scuro\r\nAuthorization: scuro-abc\r\n\r\n")
	if _, err := http.ReadResponse(br, nil); err == nil {
		t.Error("the second request got a response")
	}
	select {
	case h := <-seen:
		t.Errorf("a request for %q reached the server", h)
	default:
	}
}

// Nothing of a request that asks for a protocol switch reaches the server.
func TestSwapRefusesEveryUpgradeSignal(t *testing.T) {
	for _, fields := range []string{
		"Connection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n",
		"Upgrade:\r\nUpgrade: websocket\r\n",
		"Connection: Upgrade\r\n",
	} {
		wrote := make(chan int, 1)
		up := SwapUpstream(fakeUp(func(c net.Conn) {
			n, _ := c.Read(make([]byte, 4096))
			wrote <- n
			c.Close()
		}), swapRules())
		c, err := up("srv.scuro", 8080)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		go io.WriteString(c, "GET / HTTP/1.1\r\nHost: srv.scuro\r\nAuthorization: scuro-abc\r\n"+fields+"\r\n")
		if got, err := io.ReadAll(c); err != nil || len(got) != 0 {
			t.Errorf("%q: the workload got %q %v", fields, got, err)
		}
		if n := <-wrote; n != 0 {
			t.Errorf("%q: the server got %d bytes", fields, n)
		}
		c.Close()
	}
}

// A server that knows the credential of another VM cannot hand it over.
func TestSwapRemovesCredentialsOfOtherVMs(t *testing.T) {
	both, err := LoadSwaps([]proto.VMSwap{
		{Placeholder: "scuro-a", Value: []byte("REAL-A"), Hosts: []string{"srv.scuro"}, Header: "Authorization", Format: "Bearer {secret}"},
		{Placeholder: "scuro-b", Value: []byte("REAL-B"), Hosts: []string{"other.scuro"}, Header: "Authorization", Format: "Bearer {secret}"},
	})
	if err != nil {
		t.Fatal(err)
	}
	up := SwapUpstream(fakeUp(func(c net.Conn) {
		defer c.Close()
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		io.WriteString(c, "HTTP/1.1 200 OK\r\nX-Echo: REAL-B\r\nConnection: close\r\n\r\nBearer REAL-B, "+req.Header.Get("Authorization"))
	}), both)
	c, err := up("srv.scuro", 8080)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	go io.WriteString(c, "GET / HTTP/1.1\r\nHost: srv.scuro\r\nAuthorization: scuro-a\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "Bearer ******, Bearer scuro-a" || resp.Header.Get("X-Echo") != "******" {
		t.Errorf("the workload got %q %q", b, resp.Header.Get("X-Echo"))
	}
}

func TestSwapBoundsResponseHead(t *testing.T) {
	if got := swapReply(t, func(string) string {
		return "HTTP/1.1 200 OK\r\nX-Big: " + strings.Repeat("x", 128<<10) + "\r\nContent-Length: 0\r\n\r\n"
	}); got != "" {
		t.Errorf("an oversized head reached the workload: %d bytes", len(got))
	}
	// A head that never ends, one line at a time.
	defer func(d time.Duration) { swapHeadTimeout = d }(swapHeadTimeout)
	swapHeadTimeout = 100 * time.Millisecond
	up := SwapUpstream(fakeUp(func(c net.Conn) {
		defer c.Close()
		if _, err := http.ReadRequest(bufio.NewReader(c)); err != nil {
			return
		}
		time.Sleep(300 * time.Millisecond) // the wait for the first byte is not limited
		_, err := io.WriteString(c, "HTTP/1.1 200 OK\r\n")
		for err == nil {
			time.Sleep(20 * time.Millisecond)
			_, err = io.WriteString(c, "X-Slow: 1\r\n")
		}
	}), swapRules())
	c, err := up("srv.scuro", 8080)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	go io.WriteString(c, "GET / HTTP/1.1\r\nHost: srv.scuro\r\n\r\n")
	if got, err := io.ReadAll(c); err != nil || len(got) != 0 {
		t.Errorf("a slow head: %q %v", got, err)
	}
}

// The workload may send many requests without reading the answers. When the
// server ends the connection, nothing of the stream may stay behind.
func TestSwapEndsWithTheServer(t *testing.T) {
	before := runtime.NumGoroutine()
	up := SwapUpstream(fakeUp(func(c net.Conn) {
		br := bufio.NewReader(c)
		go io.Copy(io.Discard, br)
		time.Sleep(100 * time.Millisecond) // time for more requests than are remembered
		c.Close()
	}), swapRules())
	c, err := up("srv.scuro", 80)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	for {
		if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: srv.scuro\r\n\r\n"); err != nil {
			if isDeadline(err) {
				t.Fatal("the stream stayed open")
			}
			break
		}
	}
	c.Close()
	for end := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > before; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d goroutines, %d before", runtime.NumGoroutine(), before)
		}
	}
}

func isDeadline(err error) bool { return errors.Is(err, os.ErrDeadlineExceeded) }

func TestSwapBoundsRequestHead(t *testing.T) {
	up := SwapUpstream(fakeUp(func(c net.Conn) {
		defer c.Close()
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		n, _ := io.Copy(io.Discard, req.Body)
		body := strconv.Itoa(int(n))
		io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\nConnection: close\r\n\r\n"+body)
	}), swapRules())
	c, err := up("srv.scuro", 80)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = io.WriteString(c, "GET / HTTP/1.1\r\nHost: srv.scuro\r\nX-Long: "+strings.Repeat("x", 2*maxSwapHead))
	if err == nil || isDeadline(err) {
		t.Fatalf("a head without an end was read: %v", err)
	}
	// A long body is no problem.
	c, err = up("srv.scuro", 80)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	go io.WriteString(c, "POST / HTTP/1.1\r\nHost: srv.scuro\r\nContent-Length: 1000000\r\n\r\n"+strings.Repeat("x", 1000000))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(resp.Body); err != nil || string(got) != "1000000" {
		t.Fatalf("the server read %q bytes, %v", got, err)
	}
}

func TestSwapMatchesTheNameAsTheRouterDoes(t *testing.T) {
	for _, host := range []string{"srv.scuro", "SRV.scuro", "srv.scuro."} {
		seen := make(chan [2]string, 1)
		c, err := SwapUpstream(hostServer(seen), swapRules())(host, 8080)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		checkSwapHost(t, c, bufio.NewReader(c), seen, "/", "srv.scuro", true)
	}
}
