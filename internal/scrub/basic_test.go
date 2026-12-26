package scrub

import (
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"testing"
)

func FuzzBasicEcho(f *testing.F) {
	f.Add([]byte("dummy"), uint8(1))
	f.Fuzz(func(t *testing.T, raw []byte, chunk uint8) {
		if len(raw) > 32 {
			t.Skip()
		}
		user := "user_" + hex.EncodeToString(raw)
		password := user + "_password"
		token := base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
		ph := "scuro-placeholder"
		resp := &http.Response{Header: http.Header{"X-Echo": []string{user + "|" + password + "|" + token}}, Body: io.NopCloser(fuzzChunks{strings.NewReader(user + "|" + password + "|" + token), int(chunk)%32 + 1})}
		if why := Response(resp, []Swap{{Real: user, Placeholder: ph}, {Real: password, Placeholder: ph}, {Real: token, Placeholder: ph}}, func(string, string) {}); why != "" {
			t.Fatal(why)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(got) != ph+"|"+ph+"|"+ph || resp.Header.Get("X-Echo") != string(got) {
			t.Fatal("Basic echo was not filtered exactly once")
		}
	})
}

func TestBasicFieldsAndTokenFilteredOnceAcrossChunks(t *testing.T) {
	user, password, ph := "scuro", "scuro-password", "scuro-visible-placeholder"
	token := base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
	text := strings.Repeat("!", 32767) + password + "|" + user + "|Basic " + token
	want := strings.Repeat("!", 32767) + ph + "|" + ph + "|Basic " + ph
	for _, chunk := range []int{1, 2, 7, 32768} {
		resp := &http.Response{StatusCode: 200, Header: http.Header{"X-Echo": []string{password + "|" + user + "|" + token}}, Body: io.NopCloser(fuzzChunks{strings.NewReader(text), chunk})}
		if why := Response(resp, []Swap{{Real: user, Placeholder: ph}, {Real: password, Placeholder: ph}, {Real: token, Placeholder: ph}}, func(string, string) {}); why != "" {
			t.Fatal(why)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(got) != want || resp.Header.Get("X-Echo") != ph+"|"+ph+"|"+ph {
			t.Fatal("overlapping fields or replacements were re-filtered")
		}
	}
}

func TestRepeatedShortSecretHasBoundedAuditCallbacks(t *testing.T) {
	hits := 0
	resp := &http.Response{Header: http.Header{"X-Echo": []string{strings.Repeat("a", 10000)}}, Body: io.NopCloser(strings.NewReader(strings.Repeat("a", 100000)))}
	if why := Response(resp, []Swap{{Real: "a", Placeholder: "TOKEN", Name: "login"}}, func(string, string) { hits++ }); why != "" {
		t.Fatal(why)
	}
	data, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || len(data) != 500000 || hits > 6 {
		t.Fatal("short secret caused unbounded per-occurrence audit logging")
	}
}
