package chansec

import (
	"crypto/tls"
	"net"
)

func tlsClientNoCert(c net.Conn) *tls.Conn {
	return tls.Client(c, &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true})
}

// tcpPair returns two ends of a loopback TCP connection. Unlike net.Pipe it
// buffers, as vsock does, so a side that writes an alert doesn't block until
// the other side reads.
func tcpPair() (net.Conn, net.Conn) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer l.Close()
	ch := make(chan net.Conn, 1)
	go func() { c, _ := l.Accept(); ch <- c }()
	a, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		panic(err)
	}
	return a, <-ch
}
