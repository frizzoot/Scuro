package agent

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"scuro/internal/vm"
)

func TestParseScratchMode(t *testing.T) {
	for cmdline, want := range map[string]string{
		"":                                    ScratchEncrypt,
		"console=ttyS0":                       ScratchEncrypt,
		"scuro.scratch=encrypt":               ScratchEncrypt,
		"scuro.scratch=plain":                 ScratchPlain,
		"scuro.scratch=PLAIN":                 ScratchEncrypt,
		"scuro.scratch=":                      ScratchEncrypt,
		"scuro.scratch=plain scuro.scratch=x": ScratchEncrypt, // last one wins, and fails safe
	} {
		if got := ParseScratchMode(cmdline); got != want {
			t.Errorf("%q: got %s, want %s", cmdline, got, want)
		}
	}
	// The host side writes these names.
	if vm.ScratchCmdlineKey != scratchCmdlineKey || vm.ScratchEncrypt != ScratchEncrypt || vm.ScratchPlain != ScratchPlain {
		t.Error("scratch cmdline names differ between internal/vm and the agent")
	}
}

func TestCryptParams(t *testing.T) {
	key := bytes.Repeat([]byte{0xab}, scratchKeySize)
	p, err := cryptParams(key, 253, 16, 2048*1024)
	if err != nil {
		t.Fatal(err)
	}
	want := "aes-xts-plain64 " + strings.Repeat("ab", 64) + " 0 253:16 0 3 no_read_workqueue no_write_workqueue sector_size:4096"
	if string(p) != want {
		t.Errorf("got  %s\nwant %s", p, want)
	}
	p, _ = cryptParams(key, 253, 16, 2049)
	if strings.Contains(string(p), "sector_size") || !strings.Contains(string(p), " 0 2 no_read") {
		t.Errorf("odd size must not use 4K sectors: %s", p)
	}
	if _, err := cryptParams(key[:32], 1, 1, 8); err == nil {
		t.Error("short key accepted")
	}
}

func TestDMBuffer(t *testing.T) {
	if dmIoctlNum(dmTableLoad) != 0xc138fd09 {
		t.Errorf("DM_TABLE_LOAD = %#x", dmIoctlNum(dmTableLoad))
	}
	params := []byte("aes-xts-plain64 00 0 1:2 0 0")
	b, err := dmBuffer("scuro-scratch", dmSecureDataFlag, "crypt", 4096, params)
	if err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	if le.Uint32(b[0:]) != 4 || int(le.Uint32(b[12:])) != len(b) || le.Uint32(b[16:]) != dmHeaderSize ||
		le.Uint32(b[20:]) != 1 || le.Uint32(b[28:]) != dmSecureDataFlag {
		t.Errorf("bad header % x", b[:32])
	}
	if !bytes.HasPrefix(b[48:], []byte("scuro-scratch\x00")) {
		t.Error("bad name")
	}
	spec := b[dmHeaderSize:]
	if le.Uint64(spec[8:]) != 4096 || !bytes.HasPrefix(spec[24:], []byte("crypt\x00")) {
		t.Error("bad target spec")
	}
	if !bytes.HasPrefix(spec[dmSpecSize:], append(params, 0)) {
		t.Error("params not NUL-terminated after the spec")
	}
	if _, err := dmBuffer(strings.Repeat("x", 128), 0, "", 0, nil); err == nil {
		t.Error("long name accepted")
	}
	wipe(b)
	if !bytes.Equal(b, make([]byte, len(b))) {
		t.Error("wipe left data")
	}
}

func TestCryptoDriver(t *testing.T) {
	proc := `name         : xts(aes)
driver       : xts(ecb(aes-generic))
priority     : 100

name         : xts(aes)
driver       : xts-aes-aesni
priority     : 401

name         : aes
driver       : aes-aesni
priority     : 300
`
	if d := cryptoDriver(strings.NewReader(proc), "xts(aes)"); d != "xts-aes-aesni" {
		t.Errorf("got %q", d)
	}
	if d := cryptoDriver(strings.NewReader(proc), "cbc(aes)"); d != "" {
		t.Errorf("got %q", d)
	}
}
