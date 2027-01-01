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

func TestStoredVersion(t *testing.T) {
	type rec struct {
		Version int            `json:"version"`
		A       int            `json:"a"`
		Inner   map[string]int `json:"inner"`
	}
	for text, want := range map[string]string{
		`{"version":2,"a":1}`:                     "",
		`{"a":1}`:                                 "",
		`{"a":1,"inner":{"version":3}}`:           "",
		`{"version":3,"a":1}`:                     "format version 3",
		`{"new":1,"version":3}`:                   "format version 3",
		`{"a":["x"],"version":3,"inner":[null]}`:  "format version 3",
		`{"version":2,"new":["x"]}`:               `the unknown field "new"`,
		`{"version":{"major":3},"new":1,"a":"x"}`: "damaged",
		`{"version":3,"a":1`:                      "damaged",
		`{"version":3}{}`:                         "damaged",
		`[{"version":3}]`:                         "damaged",
	} {
		err := StoredVersion([]byte(text), new(rec), "version", 2)
		var newer *NewerError
		switch {
		case want == "" && err != nil, want != "" && err == nil:
			t.Errorf("%s: %v", text, err)
		case errors.As(err, &newer) && newer.What != want, err != nil && newer == nil && want != "damaged":
			t.Errorf("%s: %v, want %s", text, err, want)
		}
	}
}
