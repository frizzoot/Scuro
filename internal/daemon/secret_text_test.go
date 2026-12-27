package daemon

import (
	"slices"
	"testing"

	"scuro/internal/policy"
)

func TestSecretText(t *testing.T) {
	p := &policy.Policy{Network: policy.Network{Secrets: []policy.SecretRule{
		{Name: "api-key", Env: "KEY", Hosts: []string{"api.example.com"}, Header: "Authorization"},
		{Name: "llm", Env: "LLM", Hosts: []string{"a.scuro", "b.scuro"}, Header: "Authorization"},
		{Name: "host", Env: "HOST", Hosts: []string{"host.scuro", "api.example.com"}, Header: "Authorization"},
		{Name: "own", Env: "OWN", Verify: true},
	}}}
	want := []string{"api-key -> api.example.com via Authorization", "llm -> a.scuro,b.scuro via Authorization, sent by the guest agent",
		"host -> host.scuro,api.example.com via Authorization", "own -> this VM, real value in OWN"}
	if got := describe(p, false).Secrets; !slices.Equal(got, want) {
		t.Errorf("info: got %q, want %q", got, want)
	}
	want = []string{"+ secret api-key as KEY for api.example.com, header Authorization", "+ secret host as HOST for host.scuro, api.example.com, header Authorization",
		"+ secret llm as LLM for a.scuro, b.scuro, header Authorization, sent by the guest agent", "+ secret own as OWN, real value"}
	if got := diffPolicy(&policy.Policy{}, p); !slices.Equal(got, want) {
		t.Errorf("changes: got %q, want %q", got, want)
	}
}
