package cli

import (
	"errors"
	"time"

	"scuro/internal/channelkey"
	"scuro/internal/chansec"
	"scuro/internal/helperipc"
)

// callHelper is what the daemon uses to reach the helper (replaced in tests).
type callHelper func(helperipc.Request) (*helperipc.Response, error)

// helperRouterIdentity builds the router's identity from the root helper's
// key: the daemon keeps only the public half and has each handshake signed by
// the helper. If the helper cannot be reached, now or later, there is no
// identity or the handshake fails: nothing is let through.
func helperRouterIdentity(call callHelper) (*chansec.Identity, error) {
	resp, err := call(helperipc.Request{Op: helperipc.OpRouterIdentity})
	if err != nil {
		return nil, err
	}
	if resp.Error != "" {
		return nil, errors.New(resp.Error)
	}
	if resp.RouterIdentity == nil || len(resp.RouterIdentity.Public) != channelkey.PublicKeySize {
		return nil, errors.New("the helper sent no router key (is it older than the daemon?)")
	}
	ri := resp.RouterIdentity
	return chansec.NewRemoteIdentity(channelkey.PublicKey(ri.Public), ri.Cert, func(msg []byte) ([]byte, error) {
		r, err := call(helperipc.Request{Op: helperipc.OpRouterSign, SignMsg: msg})
		if err != nil {
			return nil, err
		}
		if r.Error != "" {
			return nil, errors.New(r.Error)
		}
		return r.Signature, nil
	})
}

func socketHelper(sock string) callHelper {
	return func(req helperipc.Request) (*helperipc.Response, error) {
		return helperipc.Call(sock, req, 5*time.Second)
	}
}
