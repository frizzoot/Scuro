package strictjson

import (
	"errors"
	"testing"
)

func TestUnmarshal(t *testing.T) {
	type rec struct {
		A int `json:"a"`
	}
	for _, s := range []string{`{"a":1}`, " {\"a\":1}\n\t "} {
		var r rec
		if err := Unmarshal([]byte(s), &r); err != nil || r.A != 1 {
			t.Errorf("%q: %+v, %v", s, r, err)
		}
	}
	for _, s := range []string{`{"a":1}}`, `{"a":1}]`, `{"a":1},`, `{"a":1}{}`, `{"a":1}garbage`, `{"a":1}}garbage`, "{\"a\":1}\x00"} {
		if err := Unmarshal([]byte(s), new(rec)); !errors.Is(err, ErrTrailing) {
			t.Errorf("%q: %v, want %v", s, err, ErrTrailing)
		}
	}
	for _, s := range []string{``, `{`, `{"b":1}`, `{"a":"x"}`} {
		if err := Unmarshal([]byte(s), new(rec)); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}
