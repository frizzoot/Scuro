//go:build !linux

package cli

import "scuro/internal/daemon"

func openHostTPM() (daemon.Sealer, func(), error) { return nil, func() {}, daemon.ErrNoSealer }
