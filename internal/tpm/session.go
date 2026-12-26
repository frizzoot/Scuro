package tpm

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// A session with a salt that only the TPM can read. A computer's TPM is often a
// chip of its own, and what passes between it and the processor can be recorded
// there. With this session a secret passes in encrypted form. It protects
// against someone who listens, not against someone who takes the TPM's place:
// the storage key that the salt is encrypted to comes over the same wires.
type session struct {
	handle   uint32
	key      []byte
	nonceTPM []byte
}

const (
	seHMAC   = 0x00
	sePolicy = 0x01

	// Session attributes: the first parameter of the command, or of the
	// response, is encrypted.
	encryptCommand  = 0x20
	encryptResponse = 0x40

	nonceSize = 32
)

// storageKey is the loaded storage key and its public area (TPMT_PUBLIC).
type storageKey struct {
	handle uint32
	public []byte
}

// objectName is the TPM's name for an object with this public area.
func objectName(public []byte) []byte {
	sum := sha256.Sum256(public)
	return append(binary.BigEndian.AppendUint16(nil, algSHA256), sum[:]...)
}

// point is the public point of the storage key as the TPM wrote it.
func (k storageKey) point() (x, y []byte, err error) {
	r := &reader{b: k.public}
	r.u16()   // type
	r.u16()   // name algorithm
	r.u32()   // attributes
	r.b2()    // policy
	r.take(6) // AES-128-CFB
	r.take(2) // no signing scheme
	c := r.u16()
	r.take(2) // no KDF
	x, y = r.b2(), r.b2()
	if r.err != nil || len(r.b) != 0 || c != curveP256 || len(x) > 32 || len(y) > 32 {
		return nil, nil, errors.New("tpm: malformed storage key")
	}
	return x, y, nil
}

// newSalt makes a salt that the owner of the storage key can compute from the
// returned point (a TPMS_ECC_POINT).
func newSalt(k storageKey) (salt, encrypted []byte, err error) {
	x, y, err := k.point()
	if err != nil {
		return nil, nil, err
	}
	pub := make([]byte, 65)
	pub[0] = 4
	copy(pub[33-len(x):], x)
	copy(pub[65-len(y):], y)
	theirs, err := ecdh.P256().NewPublicKey(pub)
	if err != nil {
		return nil, nil, fmt.Errorf("tpm: storage key: %w", err)
	}
	for {
		ours, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		z, err := ours.ECDH(theirs)
		if err != nil {
			return nil, nil, err
		}
		p := ours.PublicKey().Bytes()[1:]
		// Some TPMs drop leading zeros from these numbers before they hash
		// them. Another key avoids the question.
		if z[0] == 0 || p[0] == 0 {
			clear(z)
			continue
		}
		h := sha256.New() // KDFe
		h.Write([]byte{0, 0, 0, 1})
		h.Write(z)
		h.Write([]byte("SECRET\x00"))
		h.Write(p[:32])
		h.Write(x)
		clear(z)
		var e buf
		e.b2(p[:32])
		e.b2(p[32:])
		return h.Sum(nil), e.Bytes(), nil
	}
}

// kdfa derives 32 bytes from key, as the TPM does.
func kdfa(key []byte, label string, u, v []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte{0, 0, 0, 1})
	m.Write([]byte(label + "\x00"))
	m.Write(u)
	m.Write(v)
	m.Write([]byte{0, 0, 1, 0}) // 256 bits
	return m.Sum(nil)
}

// startSession opens a session of the given kind that is salted for k.
func (t *TPM) startSession(k storageKey, kind uint8) (*session, error) {
	salt, encrypted, err := newSalt(k)
	if err != nil {
		return nil, err
	}
	defer clear(salt)
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	var p buf
	p.b2(nonce)
	p.b2(encrypted)
	p.u8(kind)
	p.u16(algAES)
	p.u16(128)
	p.u16(modeCFB)
	p.u16(algSHA256)
	resp, err := t.run(command(ccStartSession, []uint32{k.handle, rhNull}, false, p.Bytes()))
	if err != nil {
		return nil, err
	}
	r := &reader{b: resp}
	s := &session{handle: r.u32()}
	s.nonceTPM = append([]byte(nil), r.b2()...)
	if r.err != nil {
		if len(resp) >= 4 {
			t.Flush(s.handle)
		}
		return nil, r.err
	}
	s.key = kdfa(salt, "ATH", s.nonceTPM, nonce)
	return s, nil
}

// end closes the session. The TPM has closed it already after a command that
// worked.
func (t *TPM) end(s *session) {
	clear(s.key)
	t.Flush(s.handle)
}

// stream is the key stream for a parameter in the message that newer belongs to.
func (s *session) stream(newer, older []byte, decrypt bool) (cipher.Stream, error) {
	k := kdfa(s.key, "CFB", newer, older)
	defer clear(k)
	b, err := aes.NewCipher(k[:16])
	if err != nil {
		return nil, err
	}
	if decrypt {
		return cipher.NewCFBDecrypter(b, k[16:]), nil
	}
	return cipher.NewCFBEncrypter(b, k[16:]), nil
}

func (s *session) mac(message [32]byte, newer, older []byte, attrs uint8) []byte {
	m := hmac.New(sha256.New, s.key)
	m.Write(message[:])
	m.Write(newer)
	m.Write(older)
	m.Write([]byte{attrs})
	return m.Sum(nil)
}

// first is the content of the length-prefixed value that params starts with.
func first(params []byte) ([]byte, error) {
	r := &reader{b: params}
	v := r.b2()
	return v, r.err
}

// run sends the command cc for the object handle, which has no password, and
// returns the parameters of the response. attrs says which first parameter is
// secret: it is encrypted in params itself, so the plain bytes are gone.
func (s *session) run(t *TPM, cc, handle uint32, name, params []byte, attrs uint8) ([]byte, error) {
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	if attrs&encryptCommand != 0 {
		v, err := first(params)
		if err != nil {
			return nil, err
		}
		st, err := s.stream(nonce, s.nonceTPM, false)
		if err != nil {
			return nil, err
		}
		st.XORKeyStream(v, v)
	}
	cp := binary.BigEndian.AppendUint32(nil, cc)
	cp = append(append(cp, name...), params...)
	var a buf
	a.u32(s.handle)
	a.b2(nonce)
	a.u8(attrs)
	a.b2(s.mac(sha256.Sum256(cp), nonce, s.nonceTPM, attrs))
	resp, err := t.run(commandWithAuth(cc, []uint32{handle}, a.Bytes(), params))
	if err != nil {
		return nil, err
	}
	r := &reader{b: resp}
	out := r.take(int(r.u32()))
	nonceTPM, back, mac := r.b2(), r.u8(), r.b2()
	if r.err != nil || len(r.b) != 0 {
		return nil, errors.New("tpm: malformed response")
	}
	rp := binary.BigEndian.AppendUint32(make([]byte, 4), cc) // response code 0, then the command
	if !hmac.Equal(mac, s.mac(sha256.Sum256(append(rp, out...)), nonceTPM, nonce, back)) {
		return nil, errors.New("tpm: the response does not belong to this session")
	}
	if attrs&encryptResponse != 0 {
		v, err := first(out)
		if err != nil {
			return nil, err
		}
		st, err := s.stream(nonceTPM, nonce, true)
		if err != nil {
			return nil, err
		}
		st.XORKeyStream(v, v)
	}
	return out, nil
}
