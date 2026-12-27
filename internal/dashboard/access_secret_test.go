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
		{[]string{"key -> host.scuro via Authorization"}, "Sent to host.scuro by the router. The VM never holds them"},
		{[]string{"own -> this VM, real value in OWN"}, "The VM holds the real value of own"},
		{[]string{"llm -> model.scuro via Authorization"}, "The VM holds the real value of llm"},
		{[]string{"key -> api.example.com via Authorization", "own -> this VM, real value in OWN"}, "The VM holds the real value of own"},
	} {
		m := detailModel()
		m.w, m.h = 200, 80
		m.infoSec = detReach
		m.info.Secrets = c.secrets
		out := strings.Join(strings.Fields(plainRender(m)), " ")
		if !strings.Contains(out, c.want) {
			t.Errorf("%q: no %q in\n%s", c.secrets, c.want, plainRender(m))
		}
	}
}
