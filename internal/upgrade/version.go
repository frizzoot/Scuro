package upgrade

import (
	"fmt"
	"strconv"
	"strings"
)

// VersionLess compares dotted versions number by number ("6.18.9" < "6.18.60").
// A part that is missing counts as 0. Anything after a dash is ignored.
func VersionLess(a, b string) bool {
	// The name after the numbers ("-scuro-cpu") says who built it, not how new it is.
	a, _, _ = strings.Cut(a, "-")
	b, _, _ = strings.Cut(b, "-")
	if a == "" || b == "" {
		return a == "" && b != ""
	}
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := range max(len(as), len(bs)) {
		x, y := "0", "0"
		if i < len(as) {
			x = as[i]
		}
		if i < len(bs) {
			y = bs[i]
		}
		nx, restX := leadingNumber(x)
		ny, restY := leadingNumber(y)
		if nx != ny {
			return nx < ny
		}
		if restX != restY {
			return restX < restY
		}
	}
	return false
}

// leadingNumber splits "60a" into 60 and "a".
func leadingNumber(s string) (uint64, string) {
	rest := strings.TrimLeft(s, "0123456789")
	n, _ := strconv.ParseUint(s[:len(s)-len(rest)], 10, 64) // the largest number when it is out of range
	return n, rest
}

// newest is the higher of two versions. Either may be empty.
func newest(a, b string) string {
	if a == "" || VersionLess(a, b) {
		return b
	}
	return a
}

func release(n uint64) string {
	if n == 0 {
		return "No Release"
	}
	return fmt.Sprintf("Release %d", n)
}
