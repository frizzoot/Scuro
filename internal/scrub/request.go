package scrub

import (
	"net/http"
	"strings"
	"unicode/utf8"
)

// AsksUpgrade reports whether h asks the server to switch protocols: any
// Upgrade field, even an empty one, or an "upgrade" token in any Connection
// field. A server may act on either alone.
func AsksUpgrade(h http.Header) bool {
	if _, ok := h["Upgrade"]; ok {
		return true
	}
	for _, v := range h["Connection"] {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.Trim(tok, " \t"), "upgrade") {
				return true
			}
		}
	}
	return false
}

// slashes writes as "/" the backslash and every character that Unicode
// normalization (NFKC) turns into a slash or a backslash: U+FF0F, U+FF3C and
// U+FE68.
var slashes = strings.NewReplacer(`\`, "/", "\uff0f", "/", "\uff3c", "/", "\ufe68", "/")

// PathTarget reports whether the request target of req is a path on the server
// the connection goes to, or the "*" of OPTIONS. A target that starts with two
// slashes is not: a server may read what follows them as the name of a site.
// Some servers decode %2F first, and some read a backslash, a Unicode form of
// a slash, an overlong UTF-8 sequence (such as %C0%AF), or a path after a
// leading control byte as a slash, so all of them are refused.
func PathTarget(req *http.Request) bool {
	if req.RequestURI == "*" {
		return req.Method == http.MethodOptions
	}
	if !strings.HasPrefix(req.RequestURI, "/") {
		return false
	}
	path := slashes.Replace(req.URL.Path) // decoded by the parser
	if !strings.HasPrefix(path, "/") {
		return false
	}
	rest := path[1:]
	if len(rest) == 0 {
		return true
	}
	if rest[0] < 0x20 || rest[0] == 0x7f {
		return false
	}
	if r, size := utf8.DecodeRuneInString(rest); r == utf8.RuneError && size == 1 {
		return false
	}
	return !strings.HasPrefix(rest, "/")
}
