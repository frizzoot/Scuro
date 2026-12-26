package agent

import (
	"bytes"
	"strings"
	"testing"

	"scuro/internal/tpm"
	"scuro/internal/vaultformat"
	"scuro/internal/vm"
)

func TestParseVaultMode(t *testing.T) {
	for cmdline, want := range map[string]string{
		"":                                VaultSeal,
		"scuro.vault=seal":                VaultSeal,
		"scuro.vault=plain":               VaultPlain,
		"scuro.vault=PLAIN":               VaultSeal,
		"scuro.vault=":                    VaultSeal,
		"scuro.vault=plain scuro.vault=x": VaultSeal,
		"scuro.vault=x scuro.vault=plain": VaultPlain,
	} {
		if got := ParseVaultMode(cmdline); got != want {
			t.Errorf("%q: got %s, want %s", cmdline, got, want)
		}
	}
	if vm.VaultCmdlineKey != vaultCmdlineKey || vm.VaultSeal != VaultSeal || vm.VaultPlain != VaultPlain {
		t.Error("vault cmdline names differ between internal/vm and the agent")
	}
}

func TestVaultHeader(t *testing.T) {
	blob := bytes.Repeat([]byte{7}, 300)
	b, err := vaultHeader{kind: vaultKindSealed, blob: blob}.encode()
	if err != nil || len(b) != vaultHeaderSize {
		t.Fatalf("encode: %d %v", len(b), err)
	}
	h, err := decodeVaultHeader(b)
	if err != nil || h.kind != vaultKindSealed || !bytes.Equal(h.blob, blob) {
		t.Fatalf("decode: %+v %v", h, err)
	}
	if _, err := decodeVaultHeader(make([]byte, vaultHeaderSize)); err != errVaultEmpty {
		t.Errorf("zero block: %v", err)
	}
	// Anything damaged is refused, never treated as empty.
	for name, mut := range map[string]func([]byte){
		"magic":    func(b []byte) { b[0] ^= 1 },
		"blob":     func(b []byte) { b[30] ^= 1 },
		"checksum": func(b []byte) { b[24+300] ^= 1 },
		"length":   func(b []byte) { b[23] = 0xff },
		"version":  func(b []byte) { b[11] = 9 },
	} {
		c := append([]byte(nil), b...)
		mut(c)
		if _, err := decodeVaultHeader(c); err == nil || err == errVaultEmpty {
			t.Errorf("%s: damaged header accepted (%v)", name, err)
		}
	}
	if _, err := (vaultHeader{kind: 1, blob: make([]byte, 5000)}).encode(); err == nil {
		t.Error("oversized blob accepted")
	}
}

func TestStableCmdline(t *testing.T) {
	a := vaultformat.StableCmdline("console=ttyS0 scuro.trust=AAAA scuro.scratch=encrypt")
	b := vaultformat.StableCmdline("console=ttyS0  scuro.trust=BBBB scuro.scratch=encrypt")
	if a != b || strings.Contains(a, "trust") {
		t.Errorf("router key must not be part of the vault identity: %q %q", a, b)
	}
	if vaultformat.StableCmdline("scuro.scratch=plain") == vaultformat.StableCmdline("scuro.scratch=encrypt") {
		t.Error("other settings must be part of the vault identity")
	}
}

// The vault key opens on the same boot and stays shut after any change the
// events cover.
func TestVaultEventsLockKey(t *testing.T) {
	pcrFor := func(cmdline, agent, work string) [32]byte { return tpm.Replay(VaultEvents(cmdline, agent, work)) }
	base := pcrFor("a b scuro.trust=1", "ag", "wk")
	if base != pcrFor("a b scuro.trust=2", "ag", "wk") {
		t.Error("router key changes the vault identity")
	}
	for name, v := range map[string][32]byte{
		"cmdline":  pcrFor("a c scuro.trust=1", "ag", "wk"),
		"agent":    pcrFor("a b", "ag2", "wk"),
		"workload": pcrFor("a b", "ag", "wk2"),
	} {
		if v == base {
			t.Errorf("%s change leaves the vault identity unchanged", name)
		}
	}
}
