package router

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"scuro/internal/channelkey"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/strictjson"
	"scuro/internal/tpm"
)

// Runtime records live only in the surviving helper's memory. They never hold
// credential values, guest private keys or the helper's router private key.
type runtimeState struct {
	Version      int             `json:"version"`
	Policy       json.RawMessage `json:"policy"`
	Secure       bool            `json:"secure"`
	NoInspect    bool            `json:"no_inspect"`
	Forget       bool            `json:"forget"`
	Key          []byte          `json:"agent_key,omitempty"`
	AK           []byte          `json:"attestation_key,omitempty"`
	CACert       []byte          `json:"ca_cert"`
	CAKey        []byte          `json:"ca_key"`
	Placeholders []string        `json:"placeholders,omitempty"`
}

// ConfigureRuntime must run before registration; the callback is helper-only.
func (v *VM) ConfigureRuntime(forget, noInspect bool, save func([]byte) error) {
	v.runtimeMu.Lock()
	defer v.runtimeMu.Unlock()
	v.runtimeForget, v.runtimeNoInspect, v.checkpoint = forget, noInspect, save
}

func (v *VM) runtimeState(p *policy.Policy, key channelkey.PublicKey, ak []byte) ([]byte, error) {
	ca, err := v.InspectCA()
	if err != nil {
		return nil, err
	}
	private, err := x509.MarshalPKCS8PrivateKey(ca.key)
	if err != nil {
		return nil, err
	}
	text, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	s := runtimeState{Version: 2, Policy: text, Secure: v.Secure, NoInspect: v.runtimeNoInspect, Forget: v.runtimeForget,
		Key: key, AK: ak, CACert: ca.cert.Raw, CAKey: private, Placeholders: v.Placeholders()}
	data, err := json.Marshal(s)
	if len(data) > helperipc.MaxRuntimeRecord {
		return nil, errors.New("the record of the running VM is too large")
	}
	return data, err
}

// SaveRuntime seeds the immutable CA/placeholders before the guest can fetch
// bootstrap data. Callers must not register a VM when this fails.
func (v *VM) SaveRuntime() error {
	v.runtimeMu.Lock()
	defer v.runtimeMu.Unlock()
	return v.saveRuntime(v.Pol(), v.Key(), v.AK())
}
func (v *VM) saveRuntime(p *policy.Policy, key channelkey.PublicKey, ak []byte) error {
	if v.checkpoint == nil {
		return nil
	}
	data, err := v.runtimeState(p, key, ak)
	if err != nil {
		return err
	}
	return v.checkpoint(data)
}

// EnrollIdentity checkpoints each proven public identity before publishing it.
// A nil attestation key preserves the one already pinned (channel enrollment).
func (v *VM) EnrollIdentity(key channelkey.PublicKey, ak []byte) error {
	if len(key) != channelkey.PublicKeySize {
		return errors.New("invalid agent public key")
	}
	if len(ak) > 0 {
		if _, err := tpm.ParseAK(ak); err != nil {
			return errors.New("invalid attestation public key")
		}
	}
	v.runtimeMu.Lock()
	defer v.runtimeMu.Unlock()
	oldKey, oldAK := v.Key(), v.AK()
	if len(ak) == 0 {
		ak = oldAK
	}
	if (oldKey != nil && !oldKey.Equal(key)) || (oldAK != nil && !bytes.Equal(oldAK, ak)) {
		return errors.New("the VM already has another agent key")
	}
	if oldKey != nil && bytes.Equal(oldAK, ak) {
		return nil
	}
	if err := v.saveRuntime(v.Pol(), key, ak); err != nil {
		return fmt.Errorf("cannot save the key of the guest agent: %w", err)
	}
	v.mu.Lock()
	v.key = append(channelkey.PublicKey(nil), key...)
	v.ak = append([]byte(nil), ak...)
	v.mu.Unlock()
	return nil
}

// ApplyPolicy writes the next authorized policy before publishing it. A crash
// after persistence therefore cannot restore revoked access from an old file.
func (v *VM) ApplyPolicy(p *policy.Policy) error {
	v.runtimeMu.Lock()
	defer v.runtimeMu.Unlock()
	if err := v.saveRuntime(p, v.Key(), v.AK()); err != nil {
		return err
	}
	v.SetPolicy(p)
	return nil
}

// RestoreRuntime is supplied with the helper's current live tuple, never a
// saved-VM file. Config compatibility is additionally checked by the daemon.
func RestoreRuntime(info helperipc.VMInfo, data []byte) (*VM, bool, bool, error) {
	fail := func(message string) (*VM, bool, bool, error) {
		return nil, false, false, errors.New(message)
	}
	if info.Instance == "" || info.CID < 3 || info.PID <= 0 || info.OwnerUID == nil || *info.OwnerUID < 0 || len(data) == 0 || len(data) > helperipc.MaxRuntimeRecord {
		return fail("the record of the running VM is missing or too large")
	}
	var s runtimeState
	err := strictjson.StoredVersion(data, &s, "version", 2)
	if strictjson.IsNewer(err) {
		return nil, false, false, fmt.Errorf("VM runtime record: %w", err)
	}
	if err != nil {
		return fail("the record of the running VM cannot be read")
	}
	if s.Version != 2 {
		return fail("the record of the running VM has an unknown version")
	}
	// Up to v0.1.0-alpha.2, the record of a verify secret had these empty
	// fields, which are not valid in a policy.
	text := bytes.ReplaceAll(s.Policy, []byte(`"hosts":null,"header":"",`), nil)
	p, err := policy.ParseStored(text)
	if strictjson.IsNewer(err) {
		return nil, false, false, fmt.Errorf("VM runtime record: %w", err)
	}
	if err != nil || p.Name != info.Name {
		return fail("the policy in the record is not the one of the running VM")
	}
	if len(s.Key) != 0 && len(s.Key) != channelkey.PublicKeySize {
		return fail("the recorded agent key is not valid")
	}
	if len(s.AK) > 0 {
		if _, err := tpm.ParseAK(s.AK); err != nil {
			return fail("the recorded attestation key is not valid")
		}
	}
	if len(s.AK) > 0 && len(s.Key) == 0 {
		return fail("the record has an attestation key, but no agent key")
	}
	cert, err := x509.ParseCertificate(s.CACert)
	if err != nil {
		return fail("the recorded inspection certificate is not valid")
	}
	private, err := x509.ParsePKCS8PrivateKey(s.CAKey)
	if err != nil {
		return fail("the recorded inspection key is not valid")
	}
	key, ok := private.(*ecdsa.PrivateKey)
	if !ok || !key.PublicKey.Equal(cert.PublicKey) || cert.CheckSignatureFrom(cert) != nil {
		return fail("the recorded inspection key does not match its certificate")
	}
	if len(s.Placeholders) != len(p.Network.Secrets) {
		return fail("the recorded credential placeholders do not match the policy")
	}
	for _, ph := range s.Placeholders {
		if len(ph) != 38 || !strings.HasPrefix(ph, "scuro-") || strings.IndexFunc(ph[6:], func(c rune) bool { return !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') }) != -1 {
			return fail("a recorded credential placeholder is not valid")
		}
	}
	v := &VM{Name: info.Name, Instance: info.Instance, CID: info.CID, Owner: *info.OwnerUID, Policy: p, Secure: s.Secure,
		EndToEnd: info.EndToEnd == helperipc.EndToEndOn, NoAgent: info.NoAgent, HasTPM: info.TPM != "", key: append(channelkey.PublicKey(nil), s.Key...), ak: append([]byte(nil), s.AK...),
		runtimeForget: s.Forget, runtimeNoInspect: s.NoInspect, recoveredAt: time.Now()}
	if v.HasTPM && len(s.Key) > 0 && len(s.AK) == 0 {
		return fail("the recorded attestation key of the VM is missing")
	}
	v.caOnce.Do(func() {
		v.ca = &inspectCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), leaves: map[string]*tls.Certificate{}}
	})
	v.phOnce.Do(func() { v.placeholders = append([]string(nil), s.Placeholders...) })
	// Existing streams vanished with the old process. Rate buckets restart
	// empty, never with an extra burst; byte quotas remain conservative.
	v.last = v.recoveredAt
	v.shapeUp.last = v.recoveredAt
	v.shapeDown.last = v.recoveredAt
	return v, s.Forget, s.NoInspect, nil
}

func (v *VM) Recovered() bool { return !v.recoveredAt.IsZero() }
func (v *VM) BudgetUncertain() bool {
	return v.budgetUncertainAt(time.Now())
}
func (v *VM) budgetUncertainAt(now time.Time) bool {
	b := v.Pol().Network.ByteBudget
	if b == nil || v.recoveredAt.IsZero() {
		return false
	}
	return b.Period == "" || b.Period == policy.BudgetRun || !budgetWindow(b.Period, now).After(budgetWindow(b.Period, v.recoveredAt))
}
