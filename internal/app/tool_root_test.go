package app

import "testing"

// The files of an installation are beside its programs.
func TestToolAndShareFolders(t *testing.T) {
	for _, c := range []struct {
		exe, root, share string
		installed        bool
	}{
		{"/usr/bin/scuro", "/usr/libexec/scuro", PackageDir, true},
		{"/usr/local/bin/scuro", "/usr/local/libexec/scuro", "/usr/local/share/scuro", true},
		{"/home/me/scuro/bin/scuro", "/home/me/scuro", "", false},
		{"/tmp/scuro", "", "", false},
	} {
		root, installed := toolRoot(c.exe)
		if root != c.root || installed != c.installed {
			t.Errorf("toolRoot(%s) = %q, %v", c.exe, root, installed)
		}
		if installed && shareDir(root) != c.share {
			t.Errorf("shareDir(%s) = %q, want %q", root, shareDir(root), c.share)
		}
	}
	if ShareDir() != PackageDir {
		t.Errorf("a program outside an installation uses %s", ShareDir())
	}
}
