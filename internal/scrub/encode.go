package scrub

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	// minEncodedSecret is the shortest non-login secret for which encoded
	// representations (base64, hex, percent-encoding, JSON escapes) are matched.
	minEncodedSecret = 8
	// minUnalignedBase64 is the shortest secret for which unaligned 3-byte
	// base64 interior cores are derived (at least 13 base64 chars / 78 bits).
	minUnalignedBase64 = 12
)

type rule struct {
	pattern     []byte
	placeholder string
	name        string
	login       bool
	unsent      bool
	encoded     bool
}

type span struct {
	start, end int
	swap       Swap
}

func buildRules(swaps []Swap) (rules []rule, rawSecrets []Swap, sent, refuseEncoded bool) {
	ordered := make([]Swap, 0, len(swaps))
	for _, s := range swaps {
		if s.Real == "" || s.Login && len(s.Real) < minLogin {
			continue
		}
		if !s.Unsent {
			sent = true
			refuseEncoded = true
		} else if s.RefuseEncoded {
			refuseEncoded = true
		}
		ordered = append(ordered, s)
	}
	if len(ordered) == 0 {
		return nil, nil, false, false
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		if len(ordered[i].Real) != len(ordered[j].Real) {
			return len(ordered[i].Real) > len(ordered[j].Real)
		}
		return !ordered[i].Unsent && ordered[j].Unsent // the guest knows this placeholder
	})

	seenRaw := make(map[string]bool, len(ordered))
	for _, s := range ordered {
		if !s.Login && len(s.Real) >= minEncodedSecret && !seenRaw[s.Real] {
			seenRaw[s.Real] = true
			rawSecrets = append(rawSecrets, s)
		}
		placeholder := s.Placeholder
		if s.Unsent {
			placeholder = strings.Repeat("*", len(s.Real))
		}
		rules = append(rules, rule{
			pattern:     []byte(s.Real),
			placeholder: placeholder,
			name:        s.Name,
			login:       s.Login,
			unsent:      s.Unsent,
		})
		if s.Login || len(s.Real) < minEncodedSecret {
			continue
		}
		for _, enc := range encodedLiterals(s.Real) {
			if enc == "" || enc == s.Real {
				continue
			}
			ph := s.Placeholder
			if s.Unsent {
				ph = strings.Repeat("*", len(enc))
			}
			rules = append(rules, rule{
				pattern:     []byte(enc),
				placeholder: ph,
				name:        s.Name,
				unsent:      s.Unsent,
				encoded:     true,
			})
		}
	}

	sort.SliceStable(rules, func(i, j int) bool {
		if len(rules[i].pattern) != len(rules[j].pattern) {
			return len(rules[i].pattern) > len(rules[j].pattern)
		}
		if rules[i].encoded != rules[j].encoded {
			return !rules[i].encoded
		}
		return !rules[i].unsent && rules[j].unsent
	})

	dedup := rules[:0]
	seenPat := make(map[string]bool, len(rules))
	for _, r := range rules {
		k := string(r.pattern)
		if seenPat[k] {
			continue
		}
		seenPat[k] = true
		dedup = append(dedup, r)
	}
	return dedup, rawSecrets, sent, refuseEncoded
}

func encodedLiterals(real string) []string {
	raw := []byte(real)
	out := make([]string, 0, 14)
	seen := map[string]bool{real: true}
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	// Standalone base64 in standard and URL-safe alphabets, padded and unpadded.
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		add(enc.EncodeToString(raw))
	}
	// Unaligned base64 interior cores catch secrets embedded inside a larger
	// base64-encoded value (e.g. "Bearer <secret>" or JSON) at offsets 0, 1, 2.
	if len(raw) >= minUnalignedBase64 {
		b1 := make([]byte, 1+len(raw))
		copy(b1[1:], raw)
		b2 := make([]byte, 2+len(raw))
		copy(b2[2:], raw)
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
			add(enc.EncodeToString(raw)[:4*(len(raw)/3)])
			add(enc.EncodeToString(b1)[2 : 4*(len(b1)/3)])
			add(enc.EncodeToString(b2)[3 : 4*(len(b2)/3)])
		}
	}
	// Hex (lower and upper case).
	hx := hex.EncodeToString(raw)
	add(hx)
	add(strings.ToUpper(hx))
	// Standard JSON string encodings (with and without HTML escaping).
	if jb, err := json.Marshal(real); err == nil && len(jb) >= 2 {
		add(string(jb[1 : len(jb)-1]))
	}
	var jbuf bytes.Buffer
	je := json.NewEncoder(&jbuf)
	je.SetEscapeHTML(false)
	if err := je.Encode(real); err == nil {
		js := strings.TrimSuffix(jbuf.String(), "\n")
		if len(js) >= 2 {
			add(js[1 : len(js)-1])
		}
	}
	return out
}

func fromHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

type decodedView struct {
	data     []byte
	rawStart []int
	rawEnd   []int
}

func decodePercent(in []byte) decodedView {
	v := decodedView{
		data:     make([]byte, 0, len(in)),
		rawStart: make([]int, 0, len(in)),
		rawEnd:   make([]int, 0, len(in)),
	}
	for i := 0; i < len(in); {
		if in[i] == '%' && i+2 < len(in) {
			if hi, ok1 := fromHex(in[i+1]); ok1 {
				if lo, ok2 := fromHex(in[i+2]); ok2 {
					v.data = append(v.data, hi<<4|lo)
					v.rawStart = append(v.rawStart, i)
					v.rawEnd = append(v.rawEnd, i+3)
					i += 3
					continue
				}
			}
		}
		v.data = append(v.data, in[i])
		v.rawStart = append(v.rawStart, i)
		v.rawEnd = append(v.rawEnd, i+1)
		i++
	}
	return v
}

func parseHex4(b []byte) (rune, bool) {
	if len(b) < 4 {
		return 0, false
	}
	var r rune
	for i := range 4 {
		d, ok := fromHex(b[i])
		if !ok {
			return 0, false
		}
		r = r<<4 | rune(d)
	}
	return r, true
}

func decodeJSONEscapes(in []byte) decodedView {
	v := decodedView{
		data:     make([]byte, 0, len(in)),
		rawStart: make([]int, 0, len(in)),
		rawEnd:   make([]int, 0, len(in)),
	}
	var ubuf [utf8.UTFMax]byte
	for i := 0; i < len(in); {
		if in[i] == '\\' && i+1 < len(in) {
			var b byte
			ok := true
			end := i + 2
			switch in[i+1] {
			case '"', '\\', '/':
				b = in[i+1]
			case 'b':
				b = '\b'
			case 'f':
				b = '\f'
			case 'n':
				b = '\n'
			case 'r':
				b = '\r'
			case 't':
				b = '\t'
			case 'u':
				ok = false
				if i+6 <= len(in) {
					if r, valid := parseHex4(in[i+2 : i+6]); valid {
						end = i + 6
						if utf16.IsSurrogate(r) && i+12 <= len(in) && in[i+6] == '\\' && in[i+7] == 'u' {
							if r2, valid2 := parseHex4(in[i+8 : i+12]); valid2 {
								if combined := utf16.DecodeRune(r, r2); combined != utf8.RuneError {
									r = combined
									end = i + 12
								}
							}
						}
						n := utf8.EncodeRune(ubuf[:], r)
						for j := range n {
							v.data = append(v.data, ubuf[j])
							v.rawStart = append(v.rawStart, i)
							v.rawEnd = append(v.rawEnd, end)
						}
						i = end
						continue
					}
				}
			default:
				ok = false
			}
			if ok {
				v.data = append(v.data, b)
				v.rawStart = append(v.rawStart, i)
				v.rawEnd = append(v.rawEnd, end)
				i = end
				continue
			}
		}
		v.data = append(v.data, in[i])
		v.rawStart = append(v.rawStart, i)
		v.rawEnd = append(v.rawEnd, i+1)
		i++
	}
	return v
}

func findEncodedSpans(v decodedView, rawSecrets []Swap) map[int]span {
	var found map[int]span
	for _, s := range rawSecrets {
		needle := []byte(s.Real)
		for pos := 0; pos < len(v.data); {
			idx := bytes.Index(v.data[pos:], needle)
			if idx < 0 {
				break
			}
			dStart := pos + idx
			dEnd := dStart + len(needle) - 1
			rStart := v.rawStart[dStart]
			rEnd := v.rawEnd[dEnd]
			if found == nil {
				found = make(map[int]span)
			}
			if prev, ok := found[rStart]; !ok || rEnd-rStart > prev.end-prev.start {
				found[rStart] = span{start: rStart, end: rEnd, swap: s}
			}
			pos = dStart + 1
		}
	}
	return found
}

// incompletePercentSuffix returns how many trailing bytes of in could be an
// incomplete %HH sequence (0, 1, or 2).
func incompletePercentSuffix(in []byte) int {
	n := len(in)
	if n >= 1 && in[n-1] == '%' {
		return 1
	}
	if n >= 2 && in[n-2] == '%' {
		if _, ok := fromHex(in[n-1]); ok {
			return 2
		}
	}
	return 0
}

// incompleteJSONSuffix returns how many trailing bytes of in could be an
// incomplete JSON escape sequence (\, \u, \uH, \uHH, \uHHH).
func incompleteJSONSuffix(in []byte) int {
	n := len(in)
	// Walk back past trailing hex digits (at most 3) to see if preceded by \u.
	maxBack := min(n, 5)
	for k := 1; k <= maxBack; k++ {
		if in[n-k] != '\\' {
			continue
		}
		// Count consecutive backslashes before n-k to avoid treating an escaped \\ as an open escape.
		bs := 1
		for n-k-bs >= 0 && in[n-k-bs] == '\\' {
			bs++
		}
		if bs%2 == 0 {
			return 0
		}
		tail := in[n-k:]
		if len(tail) == 1 {
			return 1 // trailing "\"
		}
		if tail[1] == 'u' {
			valid := true
			for _, c := range tail[2:] {
				if _, ok := fromHex(c); !ok {
					valid = false
					break
				}
			}
			if valid && len(tail) < 6 {
				return len(tail)
			}
		}
		return 0
	}
	return 0
}

// partialEncoded returns the longest trailing raw byte count in `in` that may
// be the beginning of a percent-encoded or JSON-escaped secret.
func partialEncoded(in []byte, rawSecrets []Swap) int {
	if len(rawSecrets) == 0 || len(in) == 0 {
		return 0
	}
	maxLen := len(rawSecrets[0].Real) // rawSecrets is sorted longest-first
	longest := 0

	// Percent-encoded tail check (only when '%' appears near the end).
	pctWin := min(len(in), 3*(maxLen-1)+2)
	pctSlice := in[len(in)-pctWin:]
	if bytes.IndexByte(pctSlice, '%') >= 0 {
		inc := incompletePercentSuffix(pctSlice)
		if inc > longest {
			longest = inc
		}
		v := decodePercent(pctSlice[:len(pctSlice)-inc])
		if p := longestDecodedPrefix(v, rawSecrets); p > 0 {
			rawKeep := (len(pctSlice) - inc - v.rawStart[len(v.data)-p]) + inc
			if rawKeep > longest {
				longest = rawKeep
			}
		}
	}

	// JSON-escaped tail check (only when '\' appears near the end).
	jsonWin := min(len(in), 6*(maxLen-1)+5)
	jsonSlice := in[len(in)-jsonWin:]
	if bytes.IndexByte(jsonSlice, '\\') >= 0 {
		inc := incompleteJSONSuffix(jsonSlice)
		if inc > longest {
			longest = inc
		}
		v := decodeJSONEscapes(jsonSlice[:len(jsonSlice)-inc])
		if p := longestDecodedPrefix(v, rawSecrets); p > 0 {
			rawKeep := (len(jsonSlice) - inc - v.rawStart[len(v.data)-p]) + inc
			if rawKeep > longest {
				longest = rawKeep
			}
		}
	}
	return longest
}

func longestDecodedPrefix(v decodedView, rawSecrets []Swap) int {
	longest := 0
	for _, s := range rawSecrets {
		for n := min(len(s.Real)-1, len(v.data)); n > longest; n-- {
			if string(v.data[len(v.data)-n:]) == s.Real[:n] {
				longest = n
			}
		}
	}
	return longest
}
