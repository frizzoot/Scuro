package imagebuild

import (
	"bufio"
	"bytes"
	"sort"
	"strings"
)

// versionLess orders Debian package versions the way `sort -V` does: runs of
// digits compare as numbers, anything else as text. That is enough for the
// driver versions of one release; dpkg's rule for "~" is not applied.
func versionLess(a, b string) bool {
	for a != "" && b != "" {
		da, db := isDigit(a[0]), isDigit(b[0])
		if da && db {
			na, ra := splitRun(a, true)
			nb, rb := splitRun(b, true)
			na, nb = strings.TrimLeft(na, "0"), strings.TrimLeft(nb, "0")
			if len(na) != len(nb) {
				return len(na) < len(nb)
			}
			if na != nb {
				return na < nb
			}
			a, b = ra, rb
			continue
		}
		ta, ra := splitRun(a, false)
		tb, rb := splitRun(b, false)
		if ta != tb {
			return ta < tb
		}
		a, b = ra, rb
	}
	return len(a) < len(b)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func splitRun(s string, digits bool) (run, rest string) {
	i := 0
	for i < len(s) && isDigit(s[i]) == digits {
		i++
	}
	return s[:i], s[i:]
}

// snapshotVersion returns the highest Version of package pkg in the given
// Packages files whose upstream part starts with upstream+"-", or "".
func snapshotVersion(indexes [][]byte, pkg, upstream string) string {
	var found []string
	for _, idx := range indexes {
		sc := bufio.NewScanner(bytes.NewReader(idx))
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		cur := ""
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) < 2 {
				continue
			}
			switch f[0] {
			case "Package:":
				cur = f[1]
			case "Version:":
				if cur == pkg && strings.HasPrefix(f[1], upstream+"-") {
					found = append(found, f[1])
				}
			}
		}
	}
	if len(found) == 0 {
		return ""
	}
	sort.Slice(found, func(i, j int) bool { return versionLess(found[i], found[j]) })
	return found[len(found)-1]
}
