package router

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/proto"
	"scuro/internal/tpm"
)

// Attest asks the VM called name for a TPM quote over its measurements and
// checks it against the attestation key the VM enrolled before its workload
// started. A fresh random nonce makes an old quote useless. A nonempty expected
// names the boot that is meant.
func (r *Router) Attest(name, expected string) (*helperipc.Attestation, error) {
	target, ok := r.VMs.ByName(name)
	if !ok || (expected != "" && target.Instance != expected) {
		return nil, fmt.Errorf("%s is not running", name)
	}
	if !target.Secure {
		return nil, errors.New("attestation needs the secure channel, and this VM runs without it")
	}
	ak := target.AK()
	if ak == nil {
		return nil, errors.New("this VM has not enrolled a TPM attestation key (no virtual TPM, or an image built before measured boot)")
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), r.DialTimeout)
	defer cancel()
	conn, err := r.dialVM(ctx, target)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(r.DialTimeout))
	if err := proto.Write(conn, proto.TypeInboundHeader, proto.InboundHeader{From: policy.PeerHost, Attest: nonce}); err != nil {
		return nil, err
	}
	var rep proto.AttestReply
	if err := proto.Read(conn, proto.TypeAttestReply, &rep); err != nil {
		return nil, fmt.Errorf("no answer from the VM's agent (an image built before measured boot?): %w", err)
	}
	if rep.Error != "" {
		return nil, fmt.Errorf("the VM's agent could not quote: %s", rep.Error)
	}
	want := tpm.Replay(rep.Events)
	a := &helperipc.Attestation{Events: rep.Events, PCR: hex.EncodeToString(want[:])}
	if channel, ok := conn.(*tls.Conn); ok {
		a.ChannelKeyExchange = channel.ConnectionState().CurveID.String()
	}
	if err := tpm.VerifyQuote(ak, rep.Quote, rep.Signature, nonce, tpm.PCR, want); err != nil {
		a.Problem = err.Error()
		r.Log.Warn("attestation FAILED", "vm", name, "err", err)
		return a, nil
	}
	a.Verified = true
	return a, nil
}
