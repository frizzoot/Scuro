package proto

import (
	"strings"
	"testing"
)

const testKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

func TestCheckLoginKey(t *testing.T) {
	got, err := CheckLoginKey(testKey + " alex@laptop")
	if err != nil || got != testKey {
		t.Fatalf("%q %v", got, err)
	}
	for _, bad := range []string{
		"", "ssh-ed25519", "ssh-dss AAAAB3NzaC1kc3M=", testKey + "\nssh-ed25519 x",
		"ssh-ed25519 AAAAB3NzaC1yc2EAAAADAQAB", // ssh-rsa data under an ed25519 name
		`command="sh" ` + testKey, "ssh-ed25519 !!notbase64",
	} {
		if _, err := CheckLoginKey(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestLoginValidate(t *testing.T) {
	l := Login{Name: "alex", UID: 1001, Hostname: "dev-box", Keys: []string{testKey}}
	if err := l.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*Login){
		"root":      func(l *Login) { l.Name = "root" },
		"bad name":  func(l *Login) { l.Name = "Some User" },
		"low uid":   func(l *Login) { l.UID = 0 },
		"host name": func(l *Login) { l.Hostname = "a_b" },
		"bad key":   func(l *Login) { l.Keys = []string{"nope"} },
	} {
		c := l
		mod(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if LoginUID(0) != 1000 || LoginUID(1005) != 1005 || LoginUID(65534) != 1000 {
		t.Fatal("LoginUID")
	}
}

func TestLoginKeysLimits(t *testing.T) {
	var lines []string
	for range MaxLoginKeys + 2 {
		lines = append(lines, testKey+" c")
	}
	lines = append(lines, "garbage")
	keys, skipped := LoginKeys(lines)
	if len(keys) != MaxLoginKeys || len(skipped) != 3 || strings.Contains(keys[0], " c") {
		t.Fatalf("%d keys, skipped %v", len(keys), skipped)
	}
}
