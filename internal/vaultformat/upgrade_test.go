package vaultformat

import (
	"strings"
	"testing"
)

func TestUpgradeRecord(t *testing.T) {
	target := strings.Repeat("ab", 32)
	for _, u := range []Upgrade{
		{Mode: UpgradeMeasure},
		{Mode: UpgradeMeasure, Events: []Event{{Name: "a", Value: "b"}}, Done: true},
		{Mode: UpgradeReseal, Target: target},
		{Mode: UpgradeReseal, Target: target, Error: "locked"},
	} {
		b, err := u.Encode()
		if err != nil || len(b) != UpgradeDiskSize {
			t.Fatalf("%+v: %d %v", u, len(b), err)
		}
		got, err := DecodeUpgrade(b)
		if err != nil || got.Mode != u.Mode || got.Target != u.Target || got.Done != u.Done || len(got.Events) != len(u.Events) {
			t.Fatalf("%+v: got %+v %v", u, got, err)
		}
	}
	for name, raw := range map[string]string{
		"empty":            "",
		"unknown mode":     `{"mode":"run"}`,
		"unknown field":    `{"mode":"measure","x":1}`,
		"trailing":         `{"mode":"measure"}{"mode":"measure"}`,
		"trailing brace":   `{"mode":"measure"}}`,
		"measure target":   `{"mode":"measure","target":"` + target + `"}`,
		"reseal no target": `{"mode":"reseal"}`,
		"short target":     `{"mode":"reseal","target":"abcd"}`,
	} {
		if _, err := DecodeUpgrade([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
