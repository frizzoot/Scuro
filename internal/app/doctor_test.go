package app

import (
	"errors"
	"strings"
	"testing"

	"scuro/internal/doctor"
	"scuro/internal/helperipc"
)

func TestDoctorNamesWhatTheServiceCannotUse(t *testing.T) {
	answers := map[string]*helperipc.Response{
		helperipc.OpLimits:          {Error: "cannot read the limits of this host: a reason"},
		helperipc.OpList:            {Unread: []helperipc.Unread{{Name: "web", Problem: "the saved definition of web cannot be used"}}},
		helperipc.OpSecretListTyped: {Unread: []helperipc.Unread{{Name: "key", Problem: "secret key cannot be used"}}, SecretsLocked: true},
	}
	be := func(r helperipc.Request) (*helperipc.Response, error) { return answers[r.Op], nil }
	got := stateFindings(be)
	want := []string{"No VM can start: cannot read the limits", "The saved definition of web", "Secret key cannot", "The secret store is locked"}
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for i, r := range got {
		if level := map[bool]doctor.Level{true: doctor.Bad, false: doctor.Warn}[i == 0]; !strings.HasPrefix(r.Msg, want[i]) || r.Level != level {
			t.Errorf("%+v", r)
		}
	}

	for name, be := range map[string]Backend{
		"all is well": func(helperipc.Request) (*helperipc.Response, error) { return &helperipc.Response{}, nil },
		"no service":  func(helperipc.Request) (*helperipc.Response, error) { return nil, errors.New("no service") },
		"old service": func(r helperipc.Request) (*helperipc.Response, error) {
			return &helperipc.Response{Error: "daemon: unknown op " + r.Op}, nil
		},
	} {
		if got := stateFindings(be); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
