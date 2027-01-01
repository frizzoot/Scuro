package strictjson

import (
	"errors"
	"fmt"
	"testing"
)

func TestStored(t *testing.T) {
	type rec struct {
		A int `json:"a"`
		B struct {
			C int `json:"c"`
		} `json:"b"`
	}
	for text, want := range map[string]string{
		`{"a":1}`:             "",
		`{"a":1,"new":{}}`:    `it is probably from a newer version of Scuro, with the unknown field "new"`,
		`{"a":1,"b":{"d":1}}`: `it is probably from a newer version of Scuro, with the unknown field "d"`,
	} {
		err := Stored([]byte(text), new(rec))
		if (want == "") != (err == nil) || err != nil && (err.Error() != want || !IsNewer(fmt.Errorf("file: %w", err)) || err != nil && !SaysNewer("x: "+err.Error())) {
			t.Errorf("%s: %v, want %q", text, err, want)
		}
	}
	// A damaged file is not from a newer version.
	for _, text := range []string{``, `{"a":1`, `{"a":"x"}`, `{"a":1}}`, `[]`} {
		if err := Stored([]byte(text), new(rec)); err == nil || IsNewer(err) {
			t.Errorf("%q: %v", text, err)
		}
	}
	if IsNewer(nil) || IsNewer(errors.New("other")) {
		t.Error("another error counts as a newer file")
	}
}

func TestVersion(t *testing.T) {
	for got, newer := range map[int]bool{-1: false, 0: false, 1: false, 2: false, 3: true} {
		if err := Version(got, 2); IsNewer(err) != newer || (err != nil) != newer {
			t.Errorf("version %d: %v", got, err)
		}
	}
}
