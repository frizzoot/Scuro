package tpm

import (
	"crypto/sha256"
	"errors"
	"fmt"
)

// Sealing: the TPM keeps a small secret that it gives back only while a PCR
// holds the value it had at sealing time. Scuro uses it for the key of a
// persistent encrypted volume (a "vault"): the guest agent seals the key to
// the measurements of the boot (kernel, command line, agent, workload), so a
// VM that boots anything else cannot unlock its own data, whoever starts it.
//
// The sealed object is a keyed-hash object under a storage key that the TPM
// derives from its owner seed (the same key every time on the same TPM, so
// nothing about the key has to be stored). The blob returned by Seal is the
// object encrypted for that TPM, so it can sit on an ordinary disk.
const (
	ccCreate       = 0x0153
	ccLoad         = 0x0157
	ccUnseal       = 0x015E
	ccStartSession = 0x0176
	ccPolicyPCR    = 0x017F

	rhNull = 0x40000007

	algKeyedHash = 0x0008
	algAES       = 0x0006
	modeCFB      = 0x0043

	attrAdminWithPolicy = 0x00000080
	attrRestrictedDec   = attrRestricted | attrDecrypt

	// rcPolicyFail is TPM_RC_POLICY_FAIL (format-1 code 0x1D).
	rcPolicyFail = 0x1D
	rcFmt1       = 0x80

	// MaxSecret bounds what Seal accepts: a TPM's sealed data limit is far
	// above this, and keys are 64 bytes.
	MaxSecret = 128
)

// ErrLocked means the TPM refused to release a sealed secret because the PCR
// no longer holds what it held at sealing time (or this is another TPM).
var ErrLocked = errors.New("tpm: the sealed secret is locked: this boot differs from the one it was sealed for")

func srkTemplate() []byte {
	var p buf
	p.u16(algECC)
	p.u16(algSHA256)
	p.u32(attrFixedTPM | attrFixedParent | attrSensitiveDataOrigin | attrUserWithAuth | attrNoDA | attrRestrictedDec)
	p.b2(nil)
	p.u16(algAES) // storage keys protect children with AES-128-CFB
	p.u16(128)
	p.u16(modeCFB)
	p.u16(algNull) // no signing scheme
	p.u16(curveP256)
	p.u16(algNull)
	p.b2(nil)
	p.b2(nil)
	return p.Bytes()
}

// createStorageKey makes the storage key under the owner hierarchy. The same TPM
// always makes the same key.
func (t *TPM) createStorageKey() (storageKey, error) {
	var p buf
	p.u16(4)
	p.b2(nil)
	p.b2(nil)
	p.b2(srkTemplate())
	p.b2(nil)
	p.u32(0)
	resp, err := t.run(command(ccCreatePrimary, []uint32{rhOwner}, true, p.Bytes()))
	if err != nil {
		return storageKey{}, err
	}
	r := &reader{b: resp}
	k := storageKey{handle: r.u32()}
	r.u32() // parameter size
	k.public = append([]byte(nil), r.b2()...)
	return k, r.err
}

// policyDigest is the digest a policy-session reaches after PolicyPCR for
// one PCR holding value: SHA-256(0 || CC_PolicyPCR || selection || SHA-256(value)).
func policyDigest(pcr int, value [32]byte) [32]byte {
	vd := sha256.Sum256(value[:])
	var b buf
	b.Write(make([]byte, 32))
	b.u32(ccPolicyPCR)
	b.Write(pcrSelection(pcr))
	b.Write(vd[:])
	return sha256.Sum256(b.Bytes())
}

func sealedTemplate(policy [32]byte) []byte {
	var p buf
	p.u16(algKeyedHash)
	p.u16(algSHA256)
	// Bound to the TPM and its storage key. No userWithAuth: the only way
	// to use the object is to satisfy its policy.
	p.u32(attrFixedTPM | attrFixedParent | attrNoDA)
	p.b2(policy[:])
	p.u16(algNull) // no scheme: plain data, not a MAC key
	p.b2(nil)      // unique
	return p.Bytes()
}

// Seal stores secret in the TPM so it can be had back only while the PCR
// holds the value it holds now. It returns the blob to keep.
func (t *TPM) Seal(pcr int, secret []byte) ([]byte, error) {
	cur, err := t.ReadPCR(pcr)
	if err != nil {
		return nil, err
	}
	return t.SealTo(pcr, cur, secret)
}

// SealTo stores secret so it can be had back only while the PCR holds value,
// which need not be what it holds now: a boot that will measure differently
// (see Replay) can be given the secret ahead of time, and no other boot can.
func (t *TPM) SealTo(pcr int, value [32]byte, secret []byte) ([]byte, error) {
	if err := checkPCR(pcr); err != nil {
		return nil, err
	}
	if len(secret) == 0 || len(secret) > MaxSecret {
		return nil, errors.New("tpm: bad secret size")
	}
	srk, err := t.createStorageKey()
	if err != nil {
		return nil, fmt.Errorf("tpm: storage key: %w", err)
	}
	defer t.Flush(srk.handle)
	s, err := t.startSession(srk, seHMAC)
	if err != nil {
		return nil, fmt.Errorf("tpm: session: %w", err)
	}
	defer t.end(s)
	p, sens := secretBuf(512), secretBuf(MaxSecret+4)
	defer p.wipe()
	defer sens.wipe()
	sens.b2(nil)    // no auth value
	sens.b2(secret) // the data
	p.b2(sens.Bytes())
	p.b2(sealedTemplate(policyDigest(pcr, value)))
	p.b2(nil)
	p.u32(0)
	resp, err := s.run(t, ccCreate, srk.handle, objectName(srk.public), p.Bytes(), encryptCommand)
	if err != nil {
		return nil, fmt.Errorf("tpm: sealing: %w", err)
	}
	r := &reader{b: resp}
	priv, pub := r.b2(), r.b2()
	if r.err != nil {
		return nil, r.err
	}
	var out buf
	out.b2(priv)
	out.b2(pub)
	return out.Bytes(), nil
}

// Unseal returns the secret in blob if the PCR holds the value it was sealed
// to, and ErrLocked if it does not.
func (t *TPM) Unseal(pcr int, blob []byte) ([]byte, error) {
	if err := checkPCR(pcr); err != nil {
		return nil, err
	}
	br := &reader{b: blob}
	priv, pub := br.b2(), br.b2()
	if br.err != nil || len(br.b) != 0 {
		return nil, errors.New("tpm: malformed sealed blob")
	}
	srk, err := t.createStorageKey()
	if err != nil {
		return nil, fmt.Errorf("tpm: storage key: %w", err)
	}
	defer t.Flush(srk.handle)

	var lp buf
	lp.b2(priv)
	lp.b2(pub)
	resp, err := t.run(command(ccLoad, []uint32{srk.handle}, true, lp.Bytes()))
	if err != nil {
		if isFmt1(err, 0x0F, 0x1A, 0x1E, 0x1F, 0x21, 0x22) { // integrity, value, size, ... : another TPM's blob
			return nil, ErrLocked
		}
		return nil, fmt.Errorf("tpm: loading the sealed object: %w", err)
	}
	r := &reader{b: resp}
	obj := r.u32()
	if r.err != nil {
		return nil, r.err
	}
	defer t.Flush(obj)

	s, err := t.startSession(srk, sePolicy)
	if err != nil {
		return nil, fmt.Errorf("tpm: policy session: %w", err)
	}
	defer t.end(s)

	var pp buf
	pp.b2(nil) // use the PCR's current value
	pp.Write(pcrSelection(pcr))
	if _, err := t.run(command(ccPolicyPCR, []uint32{s.handle}, false, pp.Bytes())); err != nil {
		return nil, fmt.Errorf("tpm: PolicyPCR: %w", err)
	}

	// Authorize with the policy session, which ends with the command.
	resp, err = s.run(t, ccUnseal, obj, objectName(pub), nil, encryptResponse)
	if err != nil {
		if isFmt1(err, rcPolicyFail) {
			return nil, ErrLocked
		}
		return nil, fmt.Errorf("tpm: unsealing: %w", err)
	}
	defer clear(resp)
	r = &reader{b: resp}
	secret := append([]byte(nil), r.b2()...)
	if r.err != nil {
		clear(secret)
		return nil, r.err
	}
	return secret, nil
}

// isFmt1 reports whether err is a format-1 response code whose number is one
// of nums (the parameter, handle or session it names is in the higher bits).
func isFmt1(err error, nums ...uint32) bool {
	rc, ok := err.(RCError)
	if !ok || uint32(rc)&rcFmt1 == 0 {
		return false
	}
	for _, n := range nums {
		if uint32(rc)&0x3F == n {
			return true
		}
	}
	return false
}

// commandWithAuth is command with a caller-made authorization area.
func commandWithAuth(cc uint32, handles []uint32, auth, params []byte) []byte {
	var body buf
	for _, h := range handles {
		body.u32(h)
	}
	body.u32(uint32(len(auth)))
	body.Write(auth)
	body.Write(params)
	var c buf
	c.u16(tagSessions)
	c.u32(uint32(10 + body.Len()))
	c.u32(cc)
	c.Write(body.Bytes())
	return c.Bytes()
}
