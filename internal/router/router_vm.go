package router

import (
	"crypto/tls"
	"strconv"
	"time"

	"scuro/internal/channelkey"
	"scuro/internal/policy"
)

// AK returns the VM's pinned TPM attestation key, or nil.
func (v *VM) AK() []byte {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.ak
}

// Key returns the VM's pinned key, or nil before enrollment.
func (v *VM) Key() channelkey.PublicKey {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.key
}

// Channel describes the VM's link for `scuro ps`.
func (v *VM) Channel() string {
	switch {
	case v.NoAgent:
		return "none"
	case !v.Secure:
		return "plaintext"
	case v.Key() == nil:
		return "waiting"
	}
	return "secure"
}

// ObservedKeyExchange reports only handshakes seen by this router.
func (v *VM) ObservedKeyExchange() string {
	if group := tls.CurveID(v.observedKEX.Load()); group != 0 {
		return group.String()
	}
	return "unknown"
}

func (v *VM) acquire(max int) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.open >= max {
		return false
	}
	v.open++
	return true
}

func (v *VM) release() {
	v.mu.Lock()
	v.open--
	v.mu.Unlock()
}

// allowRate is a token bucket using the policy's connect_rate.
func (v *VM) allowRate() bool {
	rate := policy.DefaultConnectRate
	if cr := v.Pol().Network.ConnectRate; cr != nil {
		rate = *cr
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	now := time.Now()
	if v.last.IsZero() {
		v.tokens = float64(rate.Burst)
	} else {
		v.tokens += now.Sub(v.last).Seconds() * float64(rate.PerSecond)
		if v.tokens > float64(rate.Burst) {
			v.tokens = float64(rate.Burst)
		}
	}
	v.last = now
	if v.tokens < 1 {
		return false
	}
	v.tokens--
	return true
}

// String is for logs.
func (v *VM) String() string { return v.Name + "@cid" + strconv.FormatUint(uint64(v.CID), 10) }

// Pol returns the policy in force for the VM.
func (v *VM) Pol() *policy.Policy {
	if p := v.live.Load(); p != nil {
		return p
	}
	return v.Policy
}

// SetPolicy replaces the VM's policy for every decision from now on. The
// caller checks that only the network rules differ; streams already open are
// re-checked with Router.Revalidate.
func (v *VM) SetPolicy(p *policy.Policy) { v.live.Store(p) }
