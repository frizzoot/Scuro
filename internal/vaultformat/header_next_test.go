package vaultformat

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

func TestHeaderSecondBlob(t *testing.T) {
	one := Header{Kind: KindSealed, Blob: bytes.Repeat([]byte{1}, 300)}
	two := one
	two.Next = bytes.Repeat([]byte{2}, 310)
	enc, err := two.Encode()
	if err != nil || len(enc) != HeaderSize {
		t.Fatalf("encode: %d %v", len(enc), err)
	}
	got, err := DecodeHeader(enc)
	if err != nil || got.Kind != KindSealed || !got.Upgradable || !bytes.Equal(got.Blob, one.Blob) || !bytes.Equal(got.Next, two.Next) {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	single, _ := one.Encode()
	if h, err := DecodeHeader(single); err != nil || h.Next != nil || !h.Upgradable || !bytes.Equal(h.Blob, one.Blob) {
		t.Fatalf("one blob: %+v %v", h, err)
	}
	// A header from before upgrades (version 1) still reads, and says so.
	old := append([]byte(nil), single[:24+300]...)
	old[11] = 1
	sum := sha256.Sum256(old)
	old = append(append(old, sum[:]...), make([]byte, HeaderSize-len(old)-len(sum))...)
	if h, err := DecodeHeader(old); err != nil || h.Upgradable || h.Next != nil || !bytes.Equal(h.Blob, one.Blob) {
		t.Fatalf("version 1: %+v %v", h, err)
	}
	// Damage anywhere in the second blob is caught.
	enc[24+300+4+5] ^= 1
	if _, err := DecodeHeader(enc); err == nil {
		t.Fatal("damaged second blob accepted")
	}
	for name, h := range map[string]Header{
		"plain with second": {Kind: KindPlain, Next: []byte{1}},
		"second only":       {Kind: KindSealed, Next: []byte{1}},
		"unknown kind":      {Kind: 7},
		"no kind":           {},
		"too large":         {Kind: KindSealed, Blob: make([]byte, 2000), Next: make([]byte, 2100)},
	} {
		if _, err := h.Encode(); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}
}
