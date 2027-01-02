package agent

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"scuro/internal/accept"
	"scuro/internal/httphead"
)

// Upstream opens a stream to host:port through the router.
type Upstream func(host string, port int) (net.Conn, error)

// Local proxy addresses inside the guest. The workload gets these in
// HTTP_PROXY, HTTPS_PROXY and ALL_PROXY.
const (
	HTTPProxyAddr  = "127.0.0.1:3128"
	SOCKSProxyAddr = "127.0.0.1:1080"
)

// ProxyEnv is added to the workload's environment.
var ProxyEnv = []string{
	"HTTP_PROXY=http://" + HTTPProxyAddr, "HTTPS_PROXY=http://" + HTTPProxyAddr,
	"http_proxy=http://" + HTTPProxyAddr, "https_proxy=http://" + HTTPProxyAddr,
	"ALL_PROXY=socks5h://" + SOCKSProxyAddr, "all_proxy=socks5h://" + SOCKSProxyAddr,
	"NO_PROXY=localhost,127.0.0.1,::1", "no_proxy=localhost,127.0.0.1,::1",
}

// translationEnv is added too if the VM translates its programs. The values that the
// image or the person gives come after it.
var translationEnv []string

const handshakeTimeout = 10 * time.Second

// maxConnectHead bounds the head of a CONNECT request.
const maxConnectHead = 16 << 10

// maxProxied is how many connections of the workload one local port serves at
// once. More wait their turn: this agent is PID 1, and what it holds for them
// comes out of the VM's memory.
const maxProxied = 512

// ServeHTTPConnect accepts HTTP CONNECT requests. Plain-HTTP proxying
// (absolute-URI GET) is refused: clients must use CONNECT, so the guest
// never needs an HTTP parser on the data path.
func ServeHTTPConnect(l net.Listener, up Upstream) error {
	return serveSome(l, maxProxied, func(c net.Conn) {
		c.SetDeadline(time.Now().Add(handshakeTimeout))
		lim := &httphead.Limit{R: c, N: maxConnectHead}
		br := bufio.NewReaderSize(lim, 4096)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if req.Method != http.MethodConnect {
			io.WriteString(c, "HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return
		}
		host, portStr, err := net.SplitHostPort(req.Host)
		port, perr := strconv.Atoi(portStr)
		if err != nil || perr != nil || port < 1 || port > 65535 {
			io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
			return
		}
		out, err := up(host, port)
		if err != nil {
			Logf("connect %s refused: %v", Describe(host, port), err)
			io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
			return
		}
		defer out.Close()
		if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		c.SetDeadline(time.Time{})
		// Bytes the client sent after the CONNECT header are already buffered.
		if n := br.Buffered(); n > 0 {
			b, _ := br.Peek(n)
			if _, err := out.Write(b); err != nil {
				return
			}
		}
		pipe(c, out)
	})
}

// ServeSOCKS5 accepts SOCKS5 CONNECT with no authentication. Domain names
// are passed to the router unresolved (socks5h semantics).
func ServeSOCKS5(l net.Listener, up Upstream) error {
	return serveSome(l, maxProxied, func(c net.Conn) {
		c.SetDeadline(time.Now().Add(handshakeTimeout))
		host, port, err := socksHandshake(c)
		if err != nil {
			return
		}
		out, uerr := up(host, port)
		if uerr != nil {
			Logf("connect %s refused: %v", Describe(host, port), uerr)
			c.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0}) // connection not allowed by ruleset
			return
		}
		defer out.Close()
		if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
			return
		}
		c.SetDeadline(time.Time{})
		pipe(c, out)
	})
}

var errSOCKS = errors.New("socks5: bad request")

func socksHandshake(c net.Conn) (string, int, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 5 || hdr[1] == 0 {
		return "", 0, errSOCKS
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return "", 0, errSOCKS
	}
	noAuth := false
	for _, m := range methods {
		noAuth = noAuth || m == 0
	}
	if !noAuth {
		c.Write([]byte{5, 0xff})
		return "", 0, errSOCKS
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return "", 0, err
	}
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 5 || req[2] != 0 {
		return "", 0, errSOCKS
	}
	if req[1] != 1 { // only CONNECT; no BIND, no UDP ASSOCIATE
		c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return "", 0, errSOCKS
	}
	var host string
	switch req[3] {
	case 1:
		var a [4]byte
		if _, err := io.ReadFull(c, a[:]); err != nil {
			return "", 0, errSOCKS
		}
		host = net.IP(a[:]).String()
	case 4:
		var a [16]byte
		if _, err := io.ReadFull(c, a[:]); err != nil {
			return "", 0, errSOCKS
		}
		host = net.IP(a[:]).String()
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(c, n[:]); err != nil || n[0] == 0 {
			return "", 0, errSOCKS
		}
		name := make([]byte, n[0])
		if _, err := io.ReadFull(c, name); err != nil {
			return "", 0, errSOCKS
		}
		host = string(name)
	default:
		c.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return "", 0, errSOCKS
	}
	var p [2]byte
	if _, err := io.ReadFull(c, p[:]); err != nil {
		return "", 0, errSOCKS
	}
	port := int(binary.BigEndian.Uint16(p[:]))
	if port == 0 {
		return "", 0, errSOCKS
	}
	return host, port, nil
}

func serve(l net.Listener, h func(net.Conn)) error {
	return serveSome(l, 0, h)
}

// serveSome is serve for at most limit connections at once (0: any number).
func serveSome(l net.Listener, limit int, h func(net.Conn)) error {
	var open chan struct{}
	if limit > 0 {
		open = make(chan struct{}, limit)
	}
	for {
		if open != nil {
			open <- struct{}{}
		}
		c, err := accept.Next(l, nil)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go func() {
			if open != nil {
				defer func() { <-open }()
			}
			defer c.Close()
			h(c)
		}()
	}
}

type closeWriter interface{ CloseWrite() error }

var pipeBuffers = sync.Pool{New: func() any { return new([64 << 10]byte) }}

// pipe copies both ways with half-close; it returns when both sides finish.
func pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		buf := pipeBuffers.Get().(*[64 << 10]byte)
		defer func() {
			clear(buf[:])
			pipeBuffers.Put(buf)
		}()
		io.CopyBuffer(dst, src, buf[:])
		if cw, ok := dst.(closeWriter); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
	}
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
}

// Describe is for logs.
func Describe(host string, port int) string { return fmt.Sprintf("%s:%d", host, port) }
