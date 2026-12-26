package tpm

import (
	"bytes"
	"io"
	"testing"
)

// wire records what passes between Scuro and the TPM, and can change it.
type wire struct {
	io.ReadWriter
	seen   bytes.Buffer
	change func(response []byte)
}

func (w *wire) Write(p []byte) (int, error) {
	w.seen.Write(p)
	return w.ReadWriter.Write(p)
}

func (w *wire) Read(p []byte) (int, error) {
	n, err := w.ReadWriter.Read(p)
	if w.change != nil {
		w.change(p[:n])
	}
	w.seen.Write(p[:n])
	return n, err
}

func TestSecretDoesNotPassInPlainText(t *testing.T) {
	tp := swtpm(t)
	w := &wire{ReadWriter: tp.rw}
	tp.rw = w
	secret := bytes.Repeat([]byte("PLAIN-KEY-"), 6)
	for range 20 { // each time with other keys and numbers
		blob, err := tp.Seal(PCR, secret)
		if err != nil {
			t.Fatal(err)
		}
		got, err := tp.Unseal(PCR, blob)
		if err != nil || !bytes.Equal(got, secret) {
			t.Fatalf("unsealed %q, %v", got, err)
		}
	}
	if w.seen.Len() == 0 {
		t.Fatal("nothing was recorded")
	}
	if bytes.Contains(w.seen.Bytes(), secret[:8]) {
		t.Fatal("the secret passes between Scuro and the TPM in plain text")
	}
}

func TestChangedResponseIsRefused(t *testing.T) {
	tp := swtpm(t)
	blob, err := tp.Seal(PCR, []byte("a secret of the vault"))
	if err != nil {
		t.Fatal(err)
	}
	w := &wire{ReadWriter: tp.rw}
	tp.rw = w
	w.change = func(resp []byte) {
		// The response to Unseal is the only one of this size: 10 bytes of
		// header, the size, the secret with its size, and the session.
		if len(resp) == 10+4+2+21+2+32+1+2+32 {
			resp[17] ^= 1
		}
	}
	if got, err := tp.Unseal(PCR, blob); err == nil {
		t.Fatalf("a changed response was accepted: %q", got)
	}
	w.change = nil
	if _, err := tp.Unseal(PCR, blob); err != nil {
		t.Fatal(err)
	}
}

func TestPCRAndNonceBounds(t *testing.T) {
	tp := New(nil) // refused before anything is sent
	for _, pcr := range []int{-1, 24, 1 << 20} {
		if _, err := tp.SealTo(pcr, [32]byte{}, []byte("x")); err == nil {
			t.Errorf("sealed to PCR %d", pcr)
		}
		if _, err := tp.Unseal(pcr, nil); err == nil {
			t.Errorf("unsealed from PCR %d", pcr)
		}
		if _, _, err := tp.Quote(1, make([]byte, 32), pcr); err == nil {
			t.Errorf("quoted PCR %d", pcr)
		}
		if err := VerifyQuote(nil, nil, nil, make([]byte, 32), pcr, [32]byte{}); err == nil {
			t.Errorf("verified a quote of PCR %d", pcr)
		}
	}
	for _, n := range []int{0, 1, MinNonce - 1} {
		if _, _, err := tp.Quote(1, make([]byte, n), PCR); err == nil {
			t.Errorf("quoted with a nonce of %d bytes", n)
		}
		if err := VerifyQuote(nil, nil, nil, make([]byte, n), PCR, [32]byte{}); err == nil || err.Error() != "tpm: the nonce of the request is too short" {
			t.Errorf("nonce of %d bytes: %v", n, err)
		}
	}
}
