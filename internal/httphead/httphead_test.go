package httphead

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func responseReader(raw string) (*bufio.Reader, *Input) {
	in := &Input{Source: strings.NewReader(raw)}
	return bufio.NewReaderSize(in, 4096), in
}

func TestBoundedResponsePreservesLargeBodyAndNextResponse(t *testing.T) {
	body := strings.Repeat("body", 32768)
	raw := "HTTP/1.1 200 OK\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body + "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnext"
	br, in := responseReader(raw)
	for _, want := range []string{body, "next"} {
		resp, err := ReadResponse(br, in, &http.Request{Method: "GET"}, 128)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(data) != want {
			t.Fatalf("body corrupted: len=%d err=%v", len(data), err)
		}
	}
}

func TestBoundedResponseRejectsHugeAndCumulativeInformationalHeads(t *testing.T) {
	for _, raw := range []string{
		"HTTP/1.1 200 OK\r\nX-Huge: " + strings.Repeat("x", 8192) + "\r\n\r\n",
		strings.Repeat("HTTP/1.1 103 Early Hints\r\nX-Hint: abcdefghijklmnopqrstuvwxyz\r\n\r\n", 8) + "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
	} {
		br, in := responseReader(raw)
		_, err := ReadResponse(br, in, &http.Request{Method: "GET"}, 128)
		if !errors.Is(err, ErrTooLarge) {
			t.Fatalf("oversized head accepted: %v", err)
		}
	}
}

func TestBoundedResponseInformationalAndTrailerBehavior(t *testing.T) {
	raw := "HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-End\r\n\r\n4\r\ndata\r\n0\r\nX-End: done\r\n\r\n"
	br, in := responseReader(raw)
	resp, err := ReadResponse(br, in, &http.Request{Method: "GET"}, 256)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || string(data) != "data" || resp.Trailer.Get("X-End") != "done" {
		t.Fatalf("response/trailer corrupted: %q %v %+v", data, err, resp.Trailer)
	}
}

func TestBoundedResponseHeadTimeout(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	c := &Conn{Conn: a, Idle: time.Minute, HeadDeadline: time.Now().Add(-time.Second)}
	_, err := c.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("expired absolute head deadline ignored")
	}
}

func TestResponseTrailerLimit(t *testing.T) {
	raw := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-End\r\n\r\n0\r\nX-End: " + strings.Repeat("x", 8192) + "\r\n\r\n"
	br, in := responseReader(raw)
	resp, err := ReadResponse(br, in, &http.Request{Method: "GET"}, 256)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if _, err := io.ReadAll(resp.Body); err == nil {
		t.Fatal("oversized trailer accepted")
	}
}
