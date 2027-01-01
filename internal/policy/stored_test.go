package policy

import (
	"testing"

	"scuro/internal/strictjson"
)

// What this build does not know in a policy that Scuro saved is from a newer
// version, also when Parse refuses it for another reason.
func TestParseStored(t *testing.T) {
	const good = `{"version":1,"name":"web","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":256,"scratch_mib":0},"gpu":{"mode":"none"},"network":{}}`
	if p, err := ParseStored([]byte(good)); err != nil || p.Name != "web" {
		t.Fatalf("%+v %v", p, err)
	}
	for text, newer := range map[string]bool{
		`{"version":2}`:                             true,
		`{"version":2,"name":null,"gpu":"all"}`:     true,
		`{"version":1,"future":null}`:               true,
		`{"version":1,"Future":{}}`:                 true,
		`{"version":1,"future":[[[[[[[[[]]]]]]]]]}`: true,
		`{"version":1,"name":"web"}`:                false,
		`{"version":1,"name":null}`:                 false,
		`{"version":2`:                              false,
		`{"name":"web"}`:                            false,
	} {
		if _, err := ParseStored([]byte(text)); err == nil || strictjson.IsNewer(err) != newer {
			t.Errorf("%s: %v", text, err)
		}
		if _, err := Parse([]byte(text)); err == nil || strictjson.IsNewer(err) {
			t.Errorf("Parse %s: %v", text, err)
		}
	}
}
