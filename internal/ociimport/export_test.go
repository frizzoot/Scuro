package ociimport

import "os"

// findProgram resolves name in the tree at root as uid and gid 1000.
func findProgram(root, name string, env []string, dir string) (string, error) {
	guest, err := os.OpenRoot(root)
	if err != nil {
		return "", err
	}
	defer guest.Close()
	return findProgramFor(guest, name, env, dir, &guestAccess{uid: 1000, gid: 1000})
}
