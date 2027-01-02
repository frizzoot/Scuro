package tpm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"testing"
)

// akPublic is the public area of an attestation key that only this test has.
func akPublic(key *ecdsa.PrivateKey) []byte {
	var b buf
	b.u16(algECC)
	b.u16(algSHA256)
	b.u32(attrRestricted | attrSign | attrFixedTPM | attrFixedParent | attrSensitiveDataOrigin)
	b.b2(nil)
	for _, v := range []uint16{algNull, algECDSA, algSHA256, curveP256, algNull} {
		b.u16(v)
	}
	b.b2(key.X.FillBytes(make([]byte, 32)))
	b.b2(key.Y.FillBytes(make([]byte, 32)))
	return b.Bytes()
}

// A VM chooses its attestation key and can sign anything with it. Only a quote
// over the value that the host expects, with the nonce of the host, passes.
func FuzzVerifyQuote(f *testing.F) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	ak := akPublic(key)
	nonce, want := make([]byte, 32), [32]byte{1}
	quote := func(nonce []byte, pcr int, value [32]byte) []byte {
		var b buf
		b.u32(attestMagic)
		b.u16(attestQuote)
		b.b2([]byte("signer"))
		b.b2(nonce)
		b.Write(make([]byte, 17+8))
		b.Write(pcrSelection(pcr))
		sum := sha256.Sum256(value[:])
		b.b2(sum[:])
		return b.Bytes()
	}
	good := quote(nonce, PCR, want)
	f.Add(ak, good)
	f.Add(ak, quote(nonce[:31], PCR, want))
	f.Add(ak, quote(nonce, PCR, [32]byte{2}))
	f.Add(ak[:len(ak)-3], good[:20])
	f.Fuzz(func(t *testing.T, public, attest []byte) {
		if parsed, err := ParseAK(public); err == nil {
			if _, err := parsed.ECDH(); err != nil {
				t.Fatal(err)
			}
		}
		digest := sha256.Sum256(attest)
		r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		var sig buf
		sig.u16(algECDSA)
		sig.u16(algSHA256)
		sig.b2(r.Bytes())
		sig.b2(s.Bytes())
		_ = VerifyQuote(public, attest, sig.Bytes(), nonce, PCR, want)
		if VerifyQuote(ak, attest, sig.Bytes(), nonce, PCR, want) != nil {
			return
		}
		a := &reader{b: attest[6:]}
		if a.b2(); string(a.b2()) != string(nonce) || string(attest[len(attest)-32:]) != string(good[len(good)-32:]) {
			t.Fatalf("accepted %x", attest)
		}
	})
}
