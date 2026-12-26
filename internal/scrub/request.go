package scrub

import (
	"net/http"
	"strings"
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
// Some servers decode %2F first, and some read a backslash or a Unicode form of
// a slash as a slash, so all of them count.
func PathTarget(req *http.Request) bool {
	if req.RequestURI == "*" {
		return req.Method == http.MethodOptions
	}
	path := slashes.Replace(req.URL.Path) // decoded by the parser
	return strings.HasPrefix(req.RequestURI, "/") && !strings.HasPrefix(path, "//")
}
