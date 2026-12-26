package httphead

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func FuzzBoundedResponse(f *testing.F) {
	f.Add("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndata", uint16(128))
	f.Add("HTTP/1.1 200 OK\r\nX: "+strings.Repeat("x", 1024)+"\r\n\r\n", uint16(128))
	f.Add("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", uint16(256))
	f.Fuzz(func(t *testing.T, raw string, budget uint16) {
		if len(raw) > 64<<10 {
			t.Skip()
		}
		limit := int64(budget%4096) + 64
		br, in := responseReader(raw)
		resp, err := ReadResponse(br, in, &http.Request{Method: "GET"}, limit)
		if err != nil {
			return
		}
		defer resp.Body.Close()
		// net/http accepts both CRLF and LF-only lines. The first empty
		// line ends the head; a later CRLF delimiter may belong to the body.
		end := -1
		for _, term := range []string{"\n\n", "\n\r\n"} {
			if i := strings.Index(raw, term); i >= 0 && (end < 0 || i+len(term) < end) {
				end = i + len(term)
			}
		}
		if end >= 0 && int64(end) > limit {
			t.Fatal("accepted head beyond byte budget")
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	})
}
