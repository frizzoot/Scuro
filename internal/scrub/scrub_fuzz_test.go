package scrub

import (
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"testing"
)

type fuzzChunks struct {
	io.Reader
	size int
}

func (r fuzzChunks) Read(p []byte) (int, error) {
	if len(p) > r.size {
		p = p[:r.size]
	}
	return r.Reader.Read(p)
}

func FuzzLiteralEchoFiltering(f *testing.F) {
	f.Add("prefix", []byte("dummy"), uint8(3))
	f.Add("", []byte{0, 1, 2}, uint8(1))
	f.Fuzz(func(t *testing.T, payload string, key []byte, chunk uint8) {
		if len(payload) > 8192 || len(key) > 64 {
			t.Skip()
		}
		real := "secret-" + hex.EncodeToString(key)
		text := payload + real + payload + real
		resp := &http.Response{StatusCode: 200, Status: "200 " + real, Header: http.Header{"X-Echo": []string{real}}, Body: io.NopCloser(fuzzChunks{strings.NewReader(text), int(chunk) + 1})}
		if reason := Response(resp, []Swap{{Name: "dummy", Real: real, Placeholder: "TOKEN"}}, func(string, string) {}); reason != "" {
			t.Fatal(reason)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(got), real) || strings.Contains(resp.Header.Get("X-Echo"), real) || strings.Contains(resp.Status, real) {
			t.Fatal("literal credential echo escaped filtering")
		}
	})
}
