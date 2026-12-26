package firewall

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestPeerEndpoints(t *testing.T) {
	dir := t.TempDir()
	fp := func(c string) string { return strings.Repeat(c, 32) }
	os.WriteFile(filepath.Join(dir, "peers.json"), []byte(`{"version":2,"peers":[
 {"name":"a","address":"ssh://agent@10.99.99.21","fingerprint":"`+fp("ab")+`","paired_at":"2026-11-15T00:00:00Z"},
 {"name":"b","address":"ssh://agent@10.99.99.22:2222","fingerprint":"`+fp("cd")+`","paired_at":"2026-11-15T00:00:00Z"},
 {"name":"c","address":"10.99.99.23:7747","fingerprint":"`+fp("ef")+`","paired_at":"2026-11-15T00:00:00Z"},
 {"name":"d","address":"ssh://agent@lab.example.org","fingerprint":"`+fp("01")+`","paired_at":"2026-11-15T00:00:00Z"},
 {"name":"e","address":"ssh://agent@8.8.8.8","fingerprint":"`+fp("23")+`","paired_at":"2026-11-15T00:00:00Z"},
 {"name":"f","fingerprint":"`+fp("45")+`","paired_at":"2026-11-15T00:00:00Z"},
 {"name":"g","address":"10.99.99.24:853","fingerprint":"`+fp("67")+`","paired_at":"2026-11-15T00:00:00Z"}
]}`), 0o644)
	want := []Endpoint{
		{netip.MustParseAddr("10.99.99.21"), 22},
		{netip.MustParseAddr("10.99.99.22"), 2222},
		{netip.MustParseAddr("10.99.99.23"), 7747},
	}
	if got := PeerEndpoints(dir); !reflect.DeepEqual(got, want) {
		t.Fatalf("PeerEndpoints = %v, want %v", got, want)
	}
	if got := PeerEndpoints(t.TempDir()); len(got) != 0 {
		t.Fatalf("empty dir gave %v", got)
	}
}
