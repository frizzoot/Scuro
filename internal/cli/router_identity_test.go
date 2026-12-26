package cli

import (
	"errors"
	"testing"

	"scuro/internal/helperipc"
)

func TestHelperRouterIdentityFailsClosed(t *testing.T) {
	cases := map[string]callHelper{
		"helper unreachable": func(helperipc.Request) (*helperipc.Response, error) { return nil, errors.New("no socket") },
		"helper error":       func(helperipc.Request) (*helperipc.Response, error) { return &helperipc.Response{Error: "no"}, nil },
		"older helper":       func(helperipc.Request) (*helperipc.Response, error) { return &helperipc.Response{}, nil },
		"short key": func(helperipc.Request) (*helperipc.Response, error) {
			return &helperipc.Response{RouterIdentity: &helperipc.RouterIdentity{Public: []byte{1}, Cert: []byte{1}}}, nil
		},
	}
	for name, call := range cases {
		if id, err := helperRouterIdentity(call); err == nil || id != nil {
			t.Errorf("%s: got an identity", name)
		}
	}
}
