package scrub

import (
	"bufio"
	"bytes"
	"net/http"
	"strings"
	"testing"
)

func TestResponseWireDoesNotLeakSecrets(t *testing.T) {
	const token = "REAL-SECRET"
	for name, raw := range map[string]string{
		"status":                  "HTTP/1.1 200 " + token + "\r\nContent-Length: 0\r\n\r\n",
		"trailer":                 "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Echo\r\n\r\n1\r\nx\r\n0\r\nX-Echo: " + token + "\r\n\r\n",
		"undeclared trailer":      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\nX-Echo: " + token + "\r\n\r\n",
		"multiple header secrets": "HTTP/1.1 200 OK\r\nX-Echo: " + token + " SECOND-SECRET\r\nContent-Length: 0\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), &http.Request{Method: "GET"})
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if reason := Response(resp, []Swap{{Real: token, Placeholder: "placeholder"}, {Real: "SECOND-SECRET", Placeholder: "second"}}, func(string, string) {}); reason != "" {
				t.Fatal(reason)
			}
			var out bytes.Buffer
			if err := resp.Write(&out); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.String(), token) || strings.Contains(out.String(), "SECOND-SECRET") {
				t.Fatalf("secret escaped scrubbing: %q", out.String())
			}
		})
	}
}
