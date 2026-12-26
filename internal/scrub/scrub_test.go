package scrub

import (
	"bufio"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

func TestBodyAcrossReads(t *testing.T) {
	const real, ph = "SECRET-VALUE-123", "scuro-abc"
	input := "aaaa" + real + "bbbb" + real + real + "cc" + real[:7]
	// One byte at a time: every split point.
	b := &body{rc: io.NopCloser(&oneByte{r: strings.NewReader(input)}), swaps: []Swap{{Real: real, Placeholder: ph, Name: "t"}}, onHit: func(string) {}}
	got, err := io.ReadAll(b)
	if err != nil {
		t.Fatal(err)
	}
	want := "aaaa" + ph + "bbbb" + ph + ph + "cc" + real[:7]
	if string(got) != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

type oneByte struct{ r io.Reader }

func (o *oneByte) Read(p []byte) (int, error) { return o.r.Read(p[:1]) }

func TestContentEncoding(t *testing.T) {
	const real = "SECRET-VALUE-123"
	for _, c := range []struct {
		fields string
		ok     bool
	}{
		{"", true},
		{"Content-Encoding: identity\r\n", true},
		{"Content-Encoding: Identity , identity\r\n", true},
		{"Content-Encoding:\r\nContent-Encoding: identity\r\n", true},
		{"Content-Encoding: gzip\r\n", false},
		{"Content-Encoding: identity\r\nContent-Encoding: gzip\r\n", false},
		{"content-encoding: identity\r\nCONTENT-ENCODING: gzip\r\n", false},
		{"Content-Encoding:\r\nContent-Encoding: gzip\r\n", false},
		{"Content-Encoding: identity, gzip\r\n", false},
		{"Content-Encoding: identity,\tbr ,identity\r\n", false},
		{"Content-Encoding: ,gzip\r\n", false},
		{"Content-Encoding: " + real + "\r\n", false},
	} {
		for _, method := range []string{"GET", "HEAD"} {
			raw := "HTTP/1.1 200 OK\r\nX-Echo: " + real + "\r\n" + c.fields + "Content-Length: 1\r\n\r\nx"
			resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), &http.Request{Method: method})
			if err != nil {
				t.Fatal(err)
			}
			why := Response(resp, []Swap{{Real: real, Placeholder: "scuro-x", Name: "t"}}, func(string, string) {})
			ok := c.ok || method == "HEAD" // no body to decode
			if (why == "") != ok {
				t.Errorf("%s %q: %q", method, c.fields, why)
			}
			if !ok && resp.Header.Get("X-Echo") != real {
				t.Errorf("%q: the response was changed before it was refused", c.fields)
			}
			if strings.Contains(why, real) || strings.Contains(why, "gzip") {
				t.Errorf("the reason carries text from the server: %q", why)
			}
		}
	}
}

func TestHeaderEchoIsScrubbed(t *testing.T) {
	resp := &http.Response{Header: http.Header{"X-Echo": {"Bearer REAL"}}, Request: &http.Request{Method: "GET"}}
	hits := 0
	if Response(resp, []Swap{{Real: "REAL", Placeholder: "scuro-x", Name: "t"}}, func(string, string) { hits++ }) != "" || resp.Header.Get("X-Echo") != "Bearer scuro-x" || hits != 1 {
		t.Errorf("%v %d", resp.Header, hits)
	}
}

func TestRefusesSecretInHeaderName(t *testing.T) {
	const real = "tok_live-aB3xY"
	read := func(raw string) *http.Response {
		t.Helper()
		resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), &http.Request{Method: "GET"})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	swaps := []Swap{{Real: "git", Placeholder: "scuro-x", Name: "login", Login: true}, {Real: real, Placeholder: "scuro-x", Name: "login"}}
	for _, name := range []string{real, "X-" + real + "-Echo", strings.ToUpper(real)} {
		resp := read("HTTP/1.1 200 OK\r\nX-Echo: " + real + "\r\n" + name + ": 1\r\nContent-Length: 0\r\n\r\n")
		why := Response(resp, swaps, func(string, string) {})
		if why == "" {
			t.Errorf("%s: passed", name)
		}
		if strings.Contains(strings.ToLower(why), strings.ToLower(real)) {
			t.Errorf("the reason carries the secret: %q", why)
		}
		if resp.Header.Get("X-Echo") != real {
			t.Errorf("%s: the response was changed before it was refused", name)
		}
	}
	// The user name of a login is often a word in ordinary header names.
	swaps[0].Real = "x-github-user"
	resp := read("HTTP/1.1 200 OK\r\nX-GitHub-User-Id: x-github-user\r\nContent-Length: 0\r\n\r\n")
	if why := Response(resp, swaps, func(string, string) {}); why != "" || resp.Header.Get("X-Github-User-Id") != "scuro-x" {
		t.Errorf("%q %v", why, resp.Header)
	}
}

// A short user name is an ordinary word. Replacing it breaks what the server
// sends, such as the pack file of a Git clone.
func TestShortUserNameStays(t *testing.T) {
	const page = "git pack data git"
	raw := "HTTP/1.1 200 OK\r\nContent-Type: application/x-git-upload-pack-result\r\nContent-Length: 28\r\n\r\n" + page + " Z2l0OnB3OnB3"[:11]
	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	swaps := []Swap{
		{Real: "git", Placeholder: "scuro-x", Name: "login", Login: true},
		{Real: "Z2l0OnB3On", Placeholder: "scuro-x", Name: "login"}, // user and password together
	}
	if why := Response(resp, swaps, func(string, string) {}); why != "" {
		t.Fatal(why)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != page+" scuro-x" || resp.Header.Get("Content-Type") != "application/x-git-upload-pack-result" {
		t.Errorf("%q %v %v", body, resp.Header, err)
	}
}

// HTTP/1.0 has no chunks, so the client learns where a body of unknown length
// ends only when the connection ends.
func TestOldHTTPResponseEndsWithTheConnection(t *testing.T) {
	const real = "SECRET-VALUE-123"
	for _, c := range []struct {
		response string
		minor    int // of the request
		chunked  bool
	}{
		{"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\n", 1, false},
		{"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n", 0, false},
		{"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n", 1, true},
	} {
		req := &http.Request{Method: "GET", ProtoMajor: 1, ProtoMinor: c.minor}
		resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(c.response+"Content-Length: 18\r\n\r\n<"+real+">")), req)
		if err != nil {
			t.Fatal(err)
		}
		if why := Response(resp, []Swap{{Real: real, Placeholder: "scuro-x", Name: "t"}}, func(string, string) {}); why != "" {
			t.Fatal(why)
		}
		var out strings.Builder
		if err := resp.Write(&out); err != nil {
			t.Fatal(err)
		}
		got := out.String()
		if resp.Close == c.chunked || strings.Contains(got, "chunked") != c.chunked || strings.Contains(got, "Connection: close") == c.chunked {
			t.Errorf("%q to HTTP/1.%d: close %v, %q", c.response, c.minor, resp.Close, got)
		}
		if !c.chunked && (!strings.HasSuffix(got, "\r\n\r\n<scuro-x>") || strings.Contains(got, "keep-alive")) {
			t.Errorf("%q", got)
		}
	}
}

// A value the connection never carried is masked in place. A response without
// it goes through unchanged, encoded or not.
func TestUnsentValues(t *testing.T) {
	const real = "SECRET-VALUE-123"
	unsent := []Swap{{Real: real, Name: "t", Unsent: true}}
	mask := strings.Repeat("*", len(real))
	read := func(enc, text string) *http.Response {
		raw := "HTTP/1.1 200 OK\r\nX-Echo: " + text + "\r\n" + enc + "Content-Length: " + strconv.Itoa(len(text)) + "\r\n\r\n" + text
		resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), &http.Request{Method: "GET"})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	for _, c := range []struct{ enc, in, head, body string }{
		{"", "a " + real + " b", "a " + mask + " b", "a " + mask + " b"},
		{"", "plain", "plain", "plain"},
		{"Content-Encoding: gzip\r\n", "zipped", "zipped", "zipped"},
	} {
		resp := read(c.enc, c.in)
		why := Response(resp, unsent, func(string, string) {})
		b, _ := io.ReadAll(resp.Body)
		if why != "" || string(b) != c.body || resp.Header.Get("X-Echo") != c.head || resp.ContentLength != int64(len(c.in)) || resp.TransferEncoding != nil {
			t.Errorf("%q: %q %q %+v", c.in, why, b, resp)
		}
	}
	// With the same value sent, the guest gets the placeholder it knows.
	resp := read("", real)
	Response(resp, append(unsent, Swap{Real: real, Placeholder: "scuro-x", Name: "t"}), func(string, string) {})
	if b, _ := io.ReadAll(resp.Body); string(b) != "scuro-x" || resp.ContentLength != -1 {
		t.Errorf("%q %d", b, resp.ContentLength)
	}
}

// Only an end that may start a value waits for more data.
func TestBodyDoesNotDelayOtherData(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	b := &body{rc: pr, swaps: []Swap{{Real: "SECRET-VALUE-123", Placeholder: "ph", Name: "t"}}, onHit: func(string) {}}
	buf := make([]byte, 100)
	for _, c := range [][2]string{{"data: one\n\n", "data: one\n\n"}, {"two SECRET-", "two "}, {"VALUE-123!", "ph!"}} {
		go io.WriteString(pw, c[0])
		n, err := b.Read(buf)
		if err != nil || string(buf[:n]) != c[1] {
			t.Fatalf("after %q: %q %v", c[0], buf[:n], err)
		}
	}
}

func TestRequestShape(t *testing.T) {
	for _, c := range []struct {
		line, fields  string
		path, upgrade bool
	}{
		{"GET /a//b", "", true, false},
		{"GET /", "Connection: keep-alive, close\r\n", true, false},
		{"OPTIONS *", "", true, false},
		{"GET //other.scuro/", "", false, false},
		{"GET ///x", "", false, false},
		{"GET /%2f%2fother.scuro/", "", false, false},
		{"GET /%2F%2Fother.scuro/", "", false, false},
		{"GET /%2Fother.scuro/", "", false, false},
		{"GET /\\other.scuro/", "", false, false},
		{"GET /%5cother.scuro/", "", false, false},
		{"GET /\uff0f\uff0fother.scuro/", "", false, false},
		{"GET /\uff0fother.scuro/", "", false, false},
		{"GET /%EF%BC%8F%EF%BC%8Fother.scuro/", "", false, false},
		{"GET /%ef%bc%8fother.scuro/", "", false, false},
		{"GET /%2F%EF%BC%8Fother.scuro/", "", false, false},
		{"GET /%EF%BC%BCother.scuro/", "", false, false},
		{"GET /%EF%B9%A8other.scuro/", "", false, false},
		{"GET /a%EF%BC%8F%EF%BC%8Fb", "", true, false},
		{"GET /?next=%EF%BC%8F%EF%BC%8Fother.scuro", "", true, false},
		{"GET /%E6%97%A5%E6%9C%AC", "", true, false},
		{"GET /a%2F%2Fb", "", true, false},
		{"GET /?next=%2F%2Fother.scuro", "", true, false},
		{"GET /?next=//other.scuro", "", true, false},
		{"GET http://other.scuro/", "", false, false},
		{"GET /", "Upgrade: websocket\r\n", true, true},
		{"GET /", "Upgrade:\r\nUpgrade: websocket\r\n", true, true},
		{"GET /", "Connection: keep-alive, uPgrade\r\n", true, true},
		{"GET /", "Connection: close\r\nconnection:\tUpgrade\r\n", true, true},
	} {
		req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(c.line + " HTTP/1.1\r\nHost: srv.scuro\r\n" + c.fields + "\r\n")))
		if err != nil {
			t.Fatal(err)
		}
		if PathTarget(req) != c.path || AsksUpgrade(req.Header) != c.upgrade {
			t.Errorf("%s %q: path %v, upgrade %v", c.line, c.fields, PathTarget(req), AsksUpgrade(req.Header))
		}
	}
}
