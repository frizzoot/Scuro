package proto

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestRoundTripLeavesStream(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, TypeConnectRequest, ConnectRequest{Host: "example.com", Port: 443}); err != nil {
		t.Fatal(err)
	}
	b.WriteString("RAW")
	var req ConnectRequest
	if err := Read(&b, TypeConnectRequest, &req); err != nil {
		t.Fatal(err)
	}
	if req.Host != "example.com" || req.Port != 443 {
		t.Fatalf("got %+v", req)
	}
	if b.String() != "RAW" {
		t.Fatalf("Read consumed past the frame: %q left", b.String())
	}
}

func frame(typ byte, body string) []byte {
	out := make([]byte, 5+len(body))
	binary.BigEndian.PutUint32(out, uint32(len(body)+1))
	out[4] = typ
	copy(out[5:], body)
	return out
}

func TestReadRejects(t *testing.T) {
	huge := make([]byte, 4)
	binary.BigEndian.PutUint32(huge, MaxFrame+1)
	cases := map[string][]byte{
		"too large":     huge,
		"empty":         {0, 0, 0, 0},
		"wrong type":    frame(2, `{"host":"a.b","port":1}`),
		"unknown field": frame(1, `{"host":"a.b","port":1,"x":1}`),
		"trailing":      frame(1, `{"host":"a.b","port":1} {}`),
		"truncated":     frame(1, `{"host":"a.b","port":1}`)[:10],
		"not json":      frame(1, `nope`),
	}
	for name, data := range cases {
		var req ConnectRequest
		if err := Read(bytes.NewReader(data), TypeConnectRequest, &req); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestWriteTooLarge(t *testing.T) {
	err := Write(&bytes.Buffer{}, TypeConnectReply, ConnectReply{Code: "x", Message: strings.Repeat("a", MaxFrame)})
	if err == nil {
		t.Fatal("oversize write accepted")
	}
}

func FuzzRead(f *testing.F) {
	f.Add(frame(1, `{"host":"a.b","port":1}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var req ConnectRequest
		_ = Read(bytes.NewReader(data), TypeConnectRequest, &req)
	})
}
