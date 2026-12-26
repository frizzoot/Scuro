//go:build !linux

package agent

import (
	"errors"

	"scuro/internal/proto"
)

func collectStats() (*proto.StatsReply, error) {
	return nil, errors.New("health reporting is only implemented on Linux guests")
}
