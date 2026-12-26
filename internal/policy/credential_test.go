package policy

import (
	"encoding/json"
	"strings"
	"testing"

	"scuro/internal/credential"
)

func TestSecretTypeRequirementIsClosedAndDoesNotGrantEgress(t *testing.T) {
	base := `{"version":1,"name":"app","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},"network":{"secrets":[{"name":"key","type":"api_key","env":"TOKEN","hosts":["example.com"],"header":"Authorization"}]}}`
	for _, kind := range []credential.Kind{credential.APIKey, credential.Opaque} {
		p, err := Parse([]byte(strings.Replace(base, `"type":"api_key"`, `"type":"`+string(kind)+`"`, 1)))
		if err != nil {
			t.Fatal(err)
		}
		if p.Network.Secrets[0].Type != kind || len(p.Network.Egress) != 0 {
			t.Fatal("type requirement changed identity or network authority")
		}
	}
	for _, kind := range []string{"ssh_key", "username_password", "API_KEY", "DUMMY-INVALID"} {
		_, err := Parse([]byte(strings.Replace(base, `"type":"api_key"`, `"type":"`+kind+`"`, 1)))
		if err == nil || strings.Contains(err.Error(), "DUMMY") {
			t.Fatal("unsupported type accepted/disclosed")
		}
	}
	p, err := Parse([]byte(strings.Replace(base, `"type":"api_key",`, "", 1)))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(p.Network.Secrets[0])
	if p.Network.Secrets[0].Type != "" || strings.Contains(string(b), `"type"`) {
		t.Fatal("legacy binding wire schema changed")
	}
}

func TestPolicyAcceptsTheUserNamesForSecretTypes(t *testing.T) {
	const pre = `{"version":1,"name":"app","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},"network":{"secrets":[`
	const post = `]}}`
	for _, tc := range []struct {
		rule string
		want credential.Kind
	}{
		{`{"name":"k","type":"general","env":"TOKEN","hosts":["example.com"],"header":"Authorization"}`, credential.Opaque},
		{`{"name":"k","type":"opaque","env":"TOKEN","hosts":["example.com"],"header":"Authorization"}`, credential.Opaque},
		{`{"name":"k","type":"login","env":"LOGIN","hosts":["example.com"],"header":"Authorization","format":"Basic {secret}"}`, credential.UsernamePassword},
		{`{"name":"k","type":"username_password","env":"LOGIN","hosts":["example.com"],"header":"Authorization","format":"Basic {secret}"}`, credential.UsernamePassword},
	} {
		p, err := Parse([]byte(pre + tc.rule + post))
		if err != nil {
			t.Fatalf("%s: %v", tc.rule, err)
		}
		if got := p.Network.Secrets[0].Type; got != tc.want {
			t.Fatalf("%s: type %q, want %q", tc.rule, got, tc.want)
		}
	}
	// Both spellings are the same policy: same hash.
	a, _ := Parse([]byte(pre + `{"name":"k","type":"general","env":"TOKEN","hosts":["example.com"],"header":"Authorization"}` + post))
	b, _ := Parse([]byte(pre + `{"name":"k","type":"opaque","env":"TOKEN","hosts":["example.com"],"header":"Authorization"}` + post))
	if a.Hash() != b.Hash() {
		t.Fatal("the same type written two ways gave two policy hashes")
	}
}
