package chansec

import (
	"crypto/tls"
	"fmt"
)

// HybridGroup names the required key exchange on authenticated Scuro links.
const HybridGroup = tls.X25519MLKEM768

// RequireHybrid applies Scuro's TLS 1.3 key-exchange policy to a new config. It
// also turns session tickets off: a resumed session skips the check of the
// other side's key.
func RequireHybrid(cfg *tls.Config) *tls.Config {
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	cfg.SessionTicketsDisabled = true
	cfg.CurvePreferences = []tls.CurveID{HybridGroup}
	check := cfg.VerifyConnection
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if state.CurveID != HybridGroup {
			return fmt.Errorf("chansec: key exchange %v does not meet the %v requirement", state.CurveID, HybridGroup)
		}
		if check != nil {
			return check(state)
		}
		return nil
	}
	return cfg
}
