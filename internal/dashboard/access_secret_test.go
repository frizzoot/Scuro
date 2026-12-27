package dashboard

import (
	"strings"
	"testing"
)

func TestAccessSaysWhoHoldsSecrets(t *testing.T) {
	for _, c := range []struct {
		secrets []string
		want    string
	}{
		{[]string{"key -> api.example.com via Authorization"}, "Sent to api.example.com by the router. The VM never holds them"},
		{[]string{"key -> api.example.com,host.scuro via Authorization"}, "Sent to api.example.com, host.scuro by the router. The VM never holds them"},
		{[]string{"key -> host.scuro,api.example.com via Authorization"}, "Sent to host.scuro, api.example.com by the router. The VM never holds them"},
		{[]string{"own -> this VM, real value in OWN"}, "The VM holds the real value of own"},
		{[]string{"own ->  via "}, "Scuro cannot tell if the VM holds the real value of own"},
		{[]string{"own"}, "Scuro cannot tell if the VM holds the real value of own"},
		{[]string{"llm -> model.scuro via Authorization, sent by the guest agent"}, "The guest agent of the VM holds the real value of llm and sends it to model.scuro"},
		{[]string{"llm -> a.scuro,b.scuro via Authorization"}, "The guest agent of the VM holds the real value of llm and sends it to a.scuro, b.scuro"},
		{[]string{"key -> api.example.com via X-Key", "own -> this VM, real value in OWN"}, "The router sends key to api.example.com, and the VM never holds it. The VM holds the real value of own"},
	} {
		m := detailModel()
		m.w, m.h = 240, 80
		m.infoSec = detReach
		m.info.Secrets = c.secrets
		out := strings.Join(strings.Fields(plainRender(m)), " ")
		if !strings.Contains(out, c.want) {
			t.Errorf("%q: no %q in\n%s", c.secrets, c.want, plainRender(m))
		}
	}
}
