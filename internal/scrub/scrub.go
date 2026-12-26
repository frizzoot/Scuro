// Package scrub removes a secret that a server echoes back in a response, so a
// credential swap cannot hand the real value to the workload. The router uses it
// for internet hosts and the guest agent for other VMs.
package scrub

import (
	"bytes"
	"io"
	"net/http"
	"sort"
	"strings"
)

// Swap is a secret that was put into a request: the real value, the
// placeholder the guest knows it by, and its name for the log.
type Swap struct {
	Real, Placeholder, Name string
	// Login marks Real as the user name of a login. It can be an ordinary word
	// ("git", "api"), so a header name may contain it, and one that is shorter
	// than minLogin stays: replacing "git" everywhere breaks what a Git server
	// sends.
	Login bool
	// Unsent marks a value that this connection has not carried: it belongs
	// to another destination or another VM. Nothing about the response may
	// change unless the value is in it, so it is masked with as many
	// asterisks, and on its own it neither changes the framing of a response
	// nor refuses an encoded one.
	Unsent bool
}

// minLogin is the length from which a user name is removed from a response.
const minLogin = 8

// Response removes the real value of every Swap secret from the
// response before the guest sees it, replacing it with the placeholder: a
// server that echoes the credential back (a debug endpoint, an error page)
// must not hand it to the workload. It reports why the response cannot be
// made safe, or "".
//
// It looks for the value as the server sent it, byte for byte, in header
// values and in the body (also across chunk boundaries). A server that
// encodes it first (base64, URL-escaping, JSON escapes) is not caught.
// A header name cannot carry a placeholder safely (it could repeat or break
// another header), so a response with the value in a header name is refused.
func Response(resp *http.Response, swaps []Swap, hit func(where, name string)) string {
	// Prefer the longest literal at a position. Never feed replacement text
	// back into matching: usernames/passwords can overlap or occur in a placeholder.
	ordered := make([]Swap, 0, len(swaps))
	sent := false // the connection carried one of the values
	for _, s := range swaps {
		if s.Real == "" || s.Login && len(s.Real) < minLogin {
			continue
		}
		if s.Unsent {
			s.Placeholder = strings.Repeat("*", len(s.Real))
		} else {
			sent = true
		}
		ordered = append(ordered, s)
	}
	if len(ordered) == 0 {
		return ""
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		if len(ordered[i].Real) != len(ordered[j].Real) {
			return len(ordered[i].Real) > len(ordered[j].Real)
		}
		return !ordered[i].Unsent && ordered[j].Unsent // the guest knows this placeholder
	})
	swaps = ordered
	// net/http has changed the case of the names by now, so ignore case.
	for k := range resp.Header {
		name := strings.ToLower(k)
		for _, s := range swaps {
			if !s.Login && strings.Contains(name, strings.ToLower(s.Real)) {
				return "the server put the secret in the name of a response header"
			}
		}
	}
	hasBody := resp.Body != nil && resp.Body != http.NoBody && (resp.Request == nil || resp.Request.Method != http.MethodHead)
	enc := encoded(resp.Header)
	if hasBody && enc && sent {
		return "the server sent a compressed or otherwise encoded response, which cannot be checked for the secret"
	}
	// Reconstruct the status text from its numeric code. An upstream can
	// otherwise echo a credential in the reason phrase, outside Header/Body.
	resp.Status = ""
	// Do not serialize upstream trailers. Their values arrive only at EOF,
	// after header scrubbing. Response.Write snapshots this nil trailer map
	// before consuming Body, so even undeclared trailers stay upstream-only.
	resp.Trailer = nil
	resp.Header.Del("Trailer")
	for k, vals := range resp.Header {
		for i := range vals {
			replaced, _ := replacePrefix([]byte(vals[i]), len(vals[i]), swaps, func(name string) { hit("a response header ("+k+")", name) })
			vals[i] = string(replaced)
		}
		resp.Header[k] = vals
	}
	if hasBody && !enc {
		if sent {
			// The length changes when a value is replaced, so send it chunked.
			resp.ContentLength = -1
			resp.Header.Del("Content-Length")
			resp.TransferEncoding = []string{"chunked"}
			if !resp.ProtoAtLeast(1, 1) || resp.Request != nil && !resp.Request.ProtoAtLeast(1, 1) {
				// HTTP/1.0 has no chunks: the end of the connection ends the body.
				resp.TransferEncoding = nil
				resp.Header.Del("Connection")
				resp.Header.Del("Keep-Alive")
				resp.Close = true
			}
		}
		resp.Body = &body{rc: resp.Body, swaps: swaps, onHit: func(name string) { hit("its response", name) }}
	}
	return ""
}

// encoded reports whether h names any content encoding other than identity. A
// client applies every one it finds, and a server can list them in one field or
// spread them over several, so all of them count.
func encoded(h http.Header) bool {
	for _, v := range h.Values("Content-Encoding") {
		for _, enc := range strings.Split(v, ",") {
			enc = strings.Trim(enc, " \t")
			if enc != "" && !strings.EqualFold(enc, "identity") {
				return true
			}
		}
	}
	return false
}

// body replaces secret values in a stream. Between reads it holds back only an
// end that may be the start of a value, so a value split across two reads is
// still found and other data (an event stream, say) is not delayed.
type body struct {
	rc      io.ReadCloser
	swaps   []Swap
	onHit   func(name string)
	buf     []byte // what one read gets
	pending []byte // not yet emitted
	out     []byte // ready to emit
	err     error
}

func (b *body) Close() error { return b.rc.Close() }

func (b *body) Read(p []byte) (int, error) {
	for len(b.out) == 0 {
		if b.err != nil {
			return 0, b.err
		}
		if b.buf == nil {
			b.buf = make([]byte, 32<<10)
		}
		n, err := b.rc.Read(b.buf)
		b.pending = append(b.pending, b.buf[:n]...)
		limit := len(b.pending) - partial(b.pending, b.swaps)
		if err != nil {
			b.err, limit = err, len(b.pending)
		}
		var consumed int
		b.out, consumed = replacePrefix(b.pending, limit, b.swaps, b.onHit)
		b.pending = append([]byte(nil), b.pending[consumed:]...)
	}
	n := copy(p, b.out)
	b.out = b.out[n:]
	return n, nil
}

// partial is the length of the longest end of in that is the start of a value
// but not all of it.
func partial(in []byte, swaps []Swap) int {
	longest := 0
	for _, s := range swaps {
		for n := min(len(s.Real)-1, len(in)); n > longest; n-- {
			if string(in[len(in)-n:]) == s.Real[:n] {
				longest = n
			}
		}
	}
	return longest
}

// Only raw input is retained between reads. A complete match may extend beyond
// limit; the unread suffix is long enough to decide every possible match there.
func replacePrefix(in []byte, limit int, swaps []Swap, hit func(string)) ([]byte, int) {
	found := false
	for _, s := range swaps {
		found = found || s.Real != "" && bytes.Contains(in, []byte(s.Real))
	}
	if !found {
		return append([]byte(nil), in[:limit]...), limit
	}
	out := make([]byte, 0, limit)
	hitNames := map[string]bool{}
	i := 0
	for i < limit {
		matched := false
		for _, s := range swaps {
			if s.Real != "" && bytes.HasPrefix(in[i:], []byte(s.Real)) {
				out = append(out, s.Placeholder...)
				i += len(s.Real)
				if !hitNames[s.Name] {
					hitNames[s.Name] = true
					hit(s.Name)
				}
				matched = true
				break
			}
		}
		if !matched {
			out = append(out, in[i])
			i++
		}
	}
	return out, i
}
