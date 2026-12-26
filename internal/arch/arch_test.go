package arch

import (
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	for _, c := range []struct {
		host, field, want string // part of the error, or "" for none
	}{
		{"amd64", "", ""},
		{"amd64", "arm64", "the image x is for an ARM computer, and this host is an x86-64 computer"},
		{"amd64", "amd64", `unknown architecture: "amd64"`}, // no version writes this
		{"amd64", "ARM64", "unknown architecture"},
		{"arm64", "arm64", ""},
		{"arm64", "", "the image x is for an x86-64 computer, and this host is an ARM computer"},
		{"arm64", "riscv64", "unknown architecture"},
	} {
		restore := SetHost(c.host)
		if c.want == "" && Field() != c.field {
			t.Errorf("a file made on %s has %q, want %q", c.host, Field(), c.field)
		}
		err := Check("the image x", c.field)
		restore()
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s host, field %q: %v, want %q", c.host, c.field, err, c.want)
		}
	}
}
