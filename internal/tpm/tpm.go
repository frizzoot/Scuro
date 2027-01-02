// Package tpm speaks just enough TPM 2.0 for Scuro's measured boot: extend and
// read a PCR, make an attestation key, and sign a quote; and, on the host,
// check such a quote. It is the standard library only: each command is a few
// fixed fields, so a general TPM stack would be far more code than it saves.
//
// The guest agent records what it booted into PCR (a register that can only
// be extended, never set) before the workload starts. Later, the TPM signs
// the PCR's value together with a fresh nonce, with a key that never leaves
// the TPM and that refuses to sign anything the TPM did not produce itself
// (a "restricted" key). So even root in the guest cannot make the TPM vouch
// for a boot that did not happen.
package tpm

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sync"
)

// PCR is the register Scuro measures into. PCRs 8-15 are for the operating
// system and cannot be reset without a reboot (unlike 16 and 23).
const PCR = 15

// Algorithm, command and handle numbers from the TPM 2.0 specification.
const (
	tagNoSessions = 0x8001
	tagSessions   = 0x8002

	ccCreatePrimary = 0x0131
	ccStartup       = 0x0144
	ccQuote         = 0x0158
	ccFlushContext  = 0x0165
	ccPCRRead       = 0x017E
	ccPCRExtend     = 0x0182

	rhOwner = 0x40000001
	rsPW    = 0x40000009

	algECC    = 0x0023
	algSHA256 = 0x000B
	algNull   = 0x0010
	algECDSA  = 0x0018
	curveP256 = 0x0003

	rcInitialize = 0x0100 // TPM2_Startup already done

	attestMagic = 0xFF544347
	attestQuote = 0x8018
)

// Attributes of the attestation key: made inside this TPM and bound to it,
// usable without a password or lockout counting, signing only, and
// restricted, so it signs only data the TPM itself built (quotes).
const (
	attrFixedTPM            = 0x00000002
	attrFixedParent         = 0x00000010
	attrSensitiveDataOrigin = 0x00000020
	attrUserWithAuth        = 0x00000040
	attrNoDA                = 0x00000400
	attrRestricted          = 0x00010000
	attrDecrypt             = 0x00020000
	attrSign                = 0x00040000

	akAttrs = attrFixedTPM | attrFixedParent | attrSensitiveDataOrigin | attrUserWithAuth | attrNoDA | attrRestricted | attrSign
)

// TPM is a connection to a TPM: /dev/tpmrm0 in a guest, a socket in tests.
type TPM struct {
	mu sync.Mutex
	rw io.ReadWriter
}

// New wraps rw, which carries one command and then its response at a time.
func New(rw io.ReadWriter) *TPM { return &TPM{rw: rw} }

type buf struct{ bytes.Buffer }

// secretBuf is a buf for a secret, with room for n bytes: a buffer that grows
// leaves its old bytes behind, where wipe does not reach them.
func secretBuf(n int) *buf {
	b := new(buf)
	b.Grow(n)
	return b
}

func (b *buf) wipe() { clear(b.Bytes()) }

func (b *buf) u8(v uint8)   { b.WriteByte(v) }
func (b *buf) u16(v uint16) { binary.Write(&b.Buffer, binary.BigEndian, v) }
func (b *buf) u32(v uint32) { binary.Write(&b.Buffer, binary.BigEndian, v) }
func (b *buf) b2(v []byte)  { b.u16(uint16(len(v))); b.Write(v) }

// pwAuth is an empty password authorization, for objects with no auth value.
func pwAuth() []byte {
	var a buf
	a.u32(rsPW)
	a.b2(nil) // nonce
	a.u8(0)   // session attributes
	a.b2(nil) // hmac (the empty password)
	return a.Bytes()
}

// command builds a command: handles, then the auth area if any, then params.
func command(cc uint32, handles []uint32, auth bool, params []byte) []byte {
	body := secretBuf(64 + 4*len(handles) + len(params))
	defer body.wipe()
	for _, h := range handles {
		body.u32(h)
	}
	tag := uint16(tagNoSessions)
	if auth {
		tag = tagSessions
		a := pwAuth()
		body.u32(uint32(len(a)))
		body.Write(a)
	}
	body.Write(params)
	c := secretBuf(10 + body.Len())
	c.u16(tag)
	c.u32(uint32(10 + body.Len()))
	c.u32(cc)
	c.Write(body.Bytes())
	return c.Bytes()
}

// RCError is a TPM response code other than success.
type RCError uint32

func (e RCError) Error() string { return fmt.Sprintf("tpm: response code %#x", uint32(e)) }

// run sends one command and returns the response after its 10-byte header. It
// clears cmd, which can hold a secret.
func (t *TPM) run(cmd []byte) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, err := t.rw.Write(cmd)
	clear(cmd)
	if err != nil {
		return nil, err
	}
	resp := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	defer clear(tmp)
	for {
		n, err := t.rw.Read(tmp)
		resp = append(resp, tmp[:n]...)
		if len(resp) >= 10 {
			size := binary.BigEndian.Uint32(resp[2:6])
			if size < 10 || size > 1<<16 {
				return nil, errors.New("tpm: bad response size")
			}
			if uint32(len(resp)) >= size {
				resp = resp[:size]
				break
			}
		}
		if err != nil {
			return nil, err
		}
	}
	if rc := binary.BigEndian.Uint32(resp[6:10]); rc != 0 {
		return nil, RCError(rc)
	}
	return resp[10:], nil
}

// reader reads TPM structures and remembers the first error.
type reader struct {
	b   []byte
	err error
}

func (r *reader) take(n int) []byte {
	if r.err != nil || n > len(r.b) || n < 0 {
		r.err = errors.New("tpm: short structure")
		return nil // not n bytes: the TPM's answer chose n
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

// number reads n bytes, at most 4, as a number. It is 0 after an error.
func (r *reader) number(n int) (v uint32) {
	for _, b := range r.take(n) {
		v = v<<8 | uint32(b)
	}
	return v
}
func (r *reader) u8() uint8   { return uint8(r.number(1)) }
func (r *reader) u16() uint16 { return uint16(r.number(2)) }
func (r *reader) u32() uint32 { return r.number(4) }
func (r *reader) b2() []byte  { return r.take(int(r.u16())) }

// Startup starts a TPM that nothing has started yet (tests; in a guest the
// firmware or the kernel does it).
func (t *TPM) Startup() error {
	var p buf
	p.u16(0) // TPM_SU_CLEAR
	_, err := t.run(command(ccStartup, nil, false, p.Bytes()))
	if rc, ok := err.(RCError); ok && rc == rcInitialize {
		return nil
	}
	return err
}

// checkPCR refuses a number outside the 24 PCRs of a selection.
func checkPCR(pcr int) error {
	if pcr < 0 || pcr > 23 {
		return errors.New("tpm: bad PCR")
	}
	return nil
}

// pcrSelection selects one PCR, which the caller has checked.
func pcrSelection(pcr int) []byte {
	var p buf
	p.u32(1) // one bank
	p.u16(algSHA256)
	p.u8(3) // 24 PCRs
	sel := [3]byte{}
	sel[pcr/8] = 1 << (pcr % 8)
	p.Write(sel[:])
	return p.Bytes()
}

// Extend adds digest to a SHA-256 PCR: pcr = SHA-256(pcr || digest).
func (t *TPM) Extend(pcr int, digest [32]byte) error {
	if err := checkPCR(pcr); err != nil {
		return err
	}
	var p buf
	p.u32(1)
	p.u16(algSHA256)
	p.Write(digest[:])
	_, err := t.run(command(ccPCRExtend, []uint32{uint32(pcr)}, true, p.Bytes()))
	return err
}

// ReadPCR returns a SHA-256 PCR's value.
func (t *TPM) ReadPCR(pcr int) ([32]byte, error) {
	var out [32]byte
	if err := checkPCR(pcr); err != nil {
		return out, err
	}
	resp, err := t.run(command(ccPCRRead, nil, false, pcrSelection(pcr)))
	if err != nil {
		return out, err
	}
	r := &reader{b: resp}
	r.u32() // update counter
	for n := r.u32(); n > 0 && r.err == nil; n-- {
		r.u16()
		r.take(int(r.u8()))
	}
	if r.u32() != 1 {
		return out, errors.New("tpm: PCR not returned")
	}
	d := r.b2()
	if r.err != nil || len(d) != 32 {
		return out, errors.New("tpm: bad PCR value")
	}
	copy(out[:], d)
	return out, nil
}

// akTemplate is the public part asked for when making the attestation key.
func akTemplate() []byte {
	var p buf
	p.u16(algECC)
	p.u16(algSHA256)
	p.u32(akAttrs)
	p.b2(nil)      // no auth policy
	p.u16(algNull) // no symmetric algorithm (signing key)
	p.u16(algECDSA)
	p.u16(algSHA256)
	p.u16(curveP256)
	p.u16(algNull) // no KDF
	p.b2(nil)      // x, filled in by the TPM
	p.b2(nil)      // y
	return p.Bytes()
}

// CreateAK makes the attestation key under the owner hierarchy and returns
// its handle and its public area (TPMT_PUBLIC), which the host pins.
func (t *TPM) CreateAK() (uint32, []byte, error) {
	var p buf
	p.u16(4) // TPM2B_SENSITIVE_CREATE: empty auth, empty data
	p.b2(nil)
	p.b2(nil)
	p.b2(akTemplate())
	p.b2(nil) // outside info
	p.u32(0)  // no creation PCRs
	resp, err := t.run(command(ccCreatePrimary, []uint32{rhOwner}, true, p.Bytes()))
	if err != nil {
		return 0, nil, err
	}
	r := &reader{b: resp}
	h := r.u32()
	r.u32() // parameter size
	pub := r.b2()
	if r.err != nil {
		return 0, nil, r.err
	}
	if _, err := ParseAK(pub); err != nil {
		return 0, nil, err
	}
	return h, append([]byte(nil), pub...), nil
}

// Flush unloads a transient object.
func (t *TPM) Flush(h uint32) error {
	var p buf
	p.u32(h)
	_, err := t.run(command(ccFlushContext, nil, false, p.Bytes()))
	return err
}

// MinNonce is the shortest nonce of a quote. A short one can repeat, and then an
// old quote passes for a new one.
const MinNonce = 16

// Quote has the key at h sign the PCR's value and nonce. It returns the
// signed structure (TPMS_ATTEST) and the signature (TPMT_SIGNATURE).
func (t *TPM) Quote(h uint32, nonce []byte, pcr int) (attest, sig []byte, err error) {
	if err := checkPCR(pcr); err != nil {
		return nil, nil, err
	}
	if len(nonce) < MinNonce || len(nonce) > 64 {
		return nil, nil, errors.New("tpm: bad nonce")
	}
	var p buf
	p.b2(nonce)
	p.u16(algNull) // the key's own scheme
	p.Write(pcrSelection(pcr))
	resp, err := t.run(command(ccQuote, []uint32{h}, true, p.Bytes()))
	if err != nil {
		return nil, nil, err
	}
	r := &reader{b: resp}
	// The parameters end where the response's own auth area begins.
	r = &reader{b: r.take(int(r.u32()))}
	attest = append([]byte(nil), r.b2()...)
	sig = append([]byte(nil), r.b...)
	if r.err != nil {
		return nil, nil, r.err
	}
	return attest, sig, nil
}

// ParseAK checks a public area is a Scuro attestation key (restricted P-256
// ECDSA signing key bound to its TPM) and returns the key.
func ParseAK(pub []byte) (*ecdsa.PublicKey, error) {
	r := &reader{b: pub}
	typ, nameAlg, attrs := r.u16(), r.u16(), r.u32()
	r.b2() // auth policy
	sym, scheme, hash, curve, kdf := r.u16(), r.u16(), r.u16(), r.u16(), r.u16()
	x, y := r.b2(), r.b2()
	switch {
	case r.err != nil || len(r.b) != 0:
		return nil, errors.New("tpm: malformed attestation key")
	case typ != algECC || nameAlg != algSHA256 || sym != algNull || scheme != algECDSA || hash != algSHA256 || curve != curveP256 || kdf != algNull:
		return nil, errors.New("tpm: attestation key is not a P-256 ECDSA SHA-256 key")
	case attrs&(attrRestricted|attrSign|attrFixedTPM|attrFixedParent|attrSensitiveDataOrigin) != attrRestricted|attrSign|attrFixedTPM|attrFixedParent|attrSensitiveDataOrigin || attrs&attrDecrypt != 0:
		return nil, fmt.Errorf("tpm: attestation key attributes %#x are not a restricted TPM-bound signing key", attrs)
	case len(x) > 32 || len(y) > 32:
		return nil, errors.New("tpm: bad attestation key point")
	}
	pt := make([]byte, 65)
	pt[0] = 4
	copy(pt[1+32-len(x):33], x)
	copy(pt[33+32-len(y):], y)
	if _, err := ecdh.P256().NewPublicKey(pt); err != nil {
		return nil, fmt.Errorf("tpm: attestation key: %w", err)
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}, nil
}

// VerifyQuote checks that the attestation key ak signed attest and that it is
// a quote over exactly this PCR with this nonce. It returns the PCR's value
// as the TPM saw it hashed (the PCR digest), for the caller to compare.
func VerifyQuote(ak, attest, sig, nonce []byte, pcr int, want [32]byte) error {
	if err := checkPCR(pcr); err != nil {
		return err
	}
	if len(nonce) < MinNonce {
		return errors.New("tpm: the nonce of the request is too short")
	}
	key, err := ParseAK(ak)
	if err != nil {
		return err
	}
	s := &reader{b: sig}
	alg, hash := s.u16(), s.u16()
	rb, sb := s.b2(), s.b2()
	if s.err != nil || len(s.b) != 0 || alg != algECDSA || hash != algSHA256 {
		return errors.New("tpm: quote signature is not ECDSA SHA-256")
	}
	digest := sha256.Sum256(attest)
	if !ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(rb), new(big.Int).SetBytes(sb)) {
		return errors.New("tpm: quote signature does not verify with the VM's attestation key")
	}
	a := &reader{b: attest}
	if a.u32() != attestMagic || a.u16() != attestQuote {
		return errors.New("tpm: signed data is not a TPM quote")
	}
	a.b2() // qualified signer
	extra := a.b2()
	a.take(17) // clock info
	a.take(8)  // firmware version
	sel := a.take(4 + 2 + 1 + 3)
	pd := a.b2()
	if a.err != nil || len(a.b) != 0 {
		return errors.New("tpm: malformed quote")
	}
	if !bytes.Equal(extra, nonce) {
		return errors.New("tpm: quote is for another request (nonce differs): possibly replayed")
	}
	if !bytes.Equal(sel, pcrSelection(pcr)) {
		return errors.New("tpm: quote covers other PCRs than asked")
	}
	if wd := sha256.Sum256(want[:]); !bytes.Equal(pd, wd[:]) {
		return ErrPCRMismatch
	}
	return nil
}

// ErrPCRMismatch means the quote is genuine but the PCR does not hold what
// the event log says: something was measured that the log does not show.
var ErrPCRMismatch = errors.New("tpm: the TPM's PCR does not match the reported measurements")

// Event is one measurement: what was measured, and its value (a hash or a
// setting), both plain text so a person can read the log.
type Event struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// The names of the events that the guest agent records at every boot, in this
// order. EventStart is measured last before the workload runs, so the
// host can tell what was recorded before anything untrusted ran.
const (
	EventCmdline  = "kernel-cmdline"
	EventAgent    = "agent-sha256"
	EventWorkload = "workload-sha256"
	EventStart    = "workload-start"
)

// Digest is what gets extended into the PCR for e.
func (e Event) Digest() [32]byte { return sha256.Sum256([]byte(e.Name + "\x00" + e.Value)) }

// Replay computes the PCR value a TPM holds after these events, starting
// from a freshly reset (all zero) PCR.
func Replay(events []Event) [32]byte {
	var pcr [32]byte
	for _, e := range events {
		d := e.Digest()
		pcr = sha256.Sum256(append(pcr[:], d[:]...))
	}
	return pcr
}
