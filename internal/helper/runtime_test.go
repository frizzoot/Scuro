package helper

import (
	"bytes"
	"strings"
	"testing"

	"scuro/internal/chansec"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

func runtimeFixture(t *testing.T) (*Server, *running) {
	t.Helper()
	s := testServer(t)
	p, err := parse(cpuPolicy)
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.reserveStart(p, 1000, false, "")
	if err != nil {
		t.Fatal(err)
	}
	r.info.PID = 123
	r.info.Image = "base"
	r.trustKey = chansec.EncodePin(s.routerKey.Public)
	return s, r
}

func TestRuntimeRecordBoundToLiveInstanceAndRouter(t *testing.T) {
	s, r := runtimeFixture(t)
	data := []byte("opaque private runtime state")
	save := helperipc.Request{Op: helperipc.OpRuntimeSave, Name: r.info.Name, ExpectedInstance: r.info.Instance, TrustKey: r.trustKey, Runtime: data}
	if got := s.Do(save); got.Error != "" || len(got.Runtime) > 0 {
		t.Fatal(got.Error, "save echoed private state")
	}
	data[0] = 'X'
	load := helperipc.Request{Op: helperipc.OpRuntimeLoad, Name: r.info.Name, ExpectedInstance: r.info.Instance}
	got := s.Do(load)
	if got.Error != "" || string(got.Runtime) != "opaque private runtime state" || got.RuntimeTrust != r.trustKey || len(got.VMs) != 1 || *got.VMs[0].OwnerUID != 1000 {
		t.Fatal("lost authoritative runtime tuple", got.Error)
	}
	got.Runtime[0] = 'X'
	if !bytes.Equal(s.Do(load).Runtime, []byte("opaque private runtime state")) {
		t.Fatal("read mutated helper storage")
	}
	for _, change := range []helperipc.Request{
		{Op: helperipc.OpRuntimeLoad, Name: r.info.Name, ExpectedInstance: "stale"},
		{Op: helperipc.OpRuntimeLoad, Name: r.info.Name},
		{Op: helperipc.OpRuntimeLoad, Name: r.info.Name, ExpectedInstance: r.info.Instance, Image: "base"},
		{Op: helperipc.OpRuntimeSave, Name: r.info.Name, ExpectedInstance: r.info.Instance, TrustKey: r.trustKey, Runtime: []byte(strings.Repeat("x", helperipc.MaxRuntimeRecord+1))},
		{Op: helperipc.OpRuntimeSave, Name: r.info.Name, ExpectedInstance: r.info.Instance, TrustKey: "wrong", Runtime: []byte("x")},
		{Op: helperipc.OpList, Runtime: []byte("x")},
	} {
		if s.Do(change).Error == "" {
			t.Fatal("invalid request accepted", change.Op)
		}
	}
	// A paused VM retains the same record. An exited/replaced instance does not.
	r.info.State = helperipc.StatePaused
	if s.Do(load).Error != "" {
		t.Fatal("paused instance lost runtime")
	}
	r.info.Instance = "replacement"
	if s.Do(load).Error == "" {
		t.Fatal("name/CID reuse exposed old state")
	}
	r.info.Instance = load.ExpectedInstance
	r.trustKey = chansec.EncodePin(newTestIdentity(t).Public)
	if s.Do(load).Error == "" {
		t.Fatal("foreign router identity recovered")
	}
}

func newTestIdentity(t *testing.T) *chansec.Identity {
	t.Helper()
	id, err := chansec.NewIdentity("foreign")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestStartKeepsTheChannelOfThePolicy(t *testing.T) {
	s := testServer(t)
	other, err := chansec.NewRouterKey("router.scuro")
	if err != nil {
		t.Fatal(err)
	}
	own, foreign := chansec.EncodePin(s.routerKey.Public), chansec.EncodePin(other.Public)
	for _, c := range []struct {
		channel, key string
		ok           bool
	}{
		{"", own, true},
		{"", "", true}, // the host turned secure channels off for every VM
		{"", foreign, false},
		{policy.SecureRequired, own, true},
		{policy.SecureRequired, "", false},
		{policy.SecureRequired, foreign, false},
		{policy.SecureOff, "", true},
		{policy.SecureOff, own, false},
	} {
		p, err := parse(cpuPolicy)
		if err != nil {
			t.Fatal(err)
		}
		p.Network.SecureChannel = c.channel
		if err := s.checkTrustKey(p, c.key); (err == nil) != c.ok {
			t.Errorf("channel %q, own key %v, foreign key %v: %v", c.channel, c.key == own, c.key == foreign, err)
		}
	}
	required := strings.Replace(cpuPolicy, `"network":{}`, `"network":{"secure_channel":"required"}`, 1)
	if resp := s.Do(helperipc.Request{Op: helperipc.OpStart, Policy: required, Image: "base"}); !strings.Contains(resp.Error, "requires the secure channel") {
		t.Errorf("start without a key: %q", resp.Error)
	}
}
