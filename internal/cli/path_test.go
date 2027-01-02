package cli

import "testing"

// The user's own directories stay first, and nothing is added twice.
func TestWithSystemDirs(t *testing.T) {
	for path, want := range map[string]string{
		"/usr/local/bin:/usr/bin:/bin:/usr/games": "/usr/local/bin:/usr/bin:/bin:/usr/games:/usr/local/sbin:/usr/sbin:/sbin",
		"/home/ann/bin:/usr/sbin:/usr/bin":        "/home/ann/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/sbin",
		"/usr/local/sbin:/usr/sbin:/sbin":         "/usr/local/sbin:/usr/sbin:/sbin",
		"":                                        "/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin",
	} {
		if got := withSystemDirs(path); got != want {
			t.Errorf("%q: got %q, want %q", path, got, want)
		}
	}
}
