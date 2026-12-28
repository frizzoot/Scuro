package helperipc

import "testing"

func TestIsOldDaemon(t *testing.T) {
	for msg, want := range map[string]bool{
		`daemon: unknown op "net-activity"`: true, `unknown op "net-activity"`: true, "unexpected control fields": true,
		`daemon: unknown op "info"`: false, "": false, "web belongs to uid 1001, and only its owner or root may do that": false,
	} {
		if got := IsOldDaemon(OpNetActivity, msg); got != want {
			t.Errorf("%q: %t", msg, got)
		}
	}
}
