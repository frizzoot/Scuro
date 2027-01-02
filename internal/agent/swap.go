package agent

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"scuro/internal/httphead"
	"scuro/internal/proto"
	"scuro/internal/scrub"
	"scuro/internal/secret"
	"scuro/internal/workload"
)

// Swap is a credential swap this agent makes for plain HTTP requests to other
// VMs (see proto.VMSwap). The real value sits in locked memory outside the Go
// heap, and the workload has only the placeholder.
type Swap struct {
	Placeholder string
	Hosts       []string
	Header      string
	Format      string
	value       *secret.Buffer
}

// swapHeadTimeout bounds the time from the first byte of a response head to its
// last. The wait for the first byte is the server's work (a model may think for
// minutes) and ends with the router's idle timeout.
var swapHeadTimeout = time.Minute

// maxSwapHead bounds the head of one request of the workload.
const maxSwapHead = 256 << 10

// VMSwaps are this VM's swaps, set once at boot.
var VMSwaps []Swap

// string returns the real value. The copy is short-lived, because an HTTP
// header needs a string; the Buffer is the long-lived home.
func (s Swap) string() string { return string(s.value.Bytes()) }

// checkSwaps validates swaps from the router before the agent uses them.
func checkSwaps(in []proto.VMSwap) error {
	if len(in) > 16 {
		return errors.New("too many credential swaps")
	}
	for _, s := range in {
		bad := s.Placeholder == "" || len(s.Value) == 0 || s.Header == "" || len(s.Hosts) == 0 ||
			len(s.Value) > 4096 || bytes.ContainsAny(s.Value, "\r\n\x00") || strings.ContainsAny(s.Header+s.Format, "\r\n\x00")
		for _, h := range s.Hosts {
			bad = bad || !strings.HasSuffix(h, VMDomain)
		}
		if bad {
			return errors.New("bad credential swap from the router")
		}
	}
	return nil
}

// CheckMachineSwaps refuses credential swaps for a machine whose root is its
// vault. Its programs run as root next to this agent and could read the real
// values from the agent's memory, so a secret for another VM must stay out of
// it. Secrets the router swaps on the host are not affected: the machine holds
// only their placeholders.
func CheckMachineSwaps(w *workload.File, swaps []Swap) error {
	if w.MachineRoot() && len(swaps) > 0 {
		return fmt.Errorf("this machine's root is its vault, so its programs run as root and could read the %d credential(s) this agent would swap for VM-to-VM requests. Remove the secrets for NAME.scuro hosts from its policy", len(swaps))
	}
	return nil
}

// LoadSwaps moves the swaps from the router into locked memory and wipes the
// decoded copies. The JSON the values arrived in passed through ordinary
// memory first; that short-lived copy is outside this protection.
func LoadSwaps(in []proto.VMSwap) ([]Swap, error) {
	var out []Swap
	for _, s := range in {
		buf, err := secret.FromBytes(s.Value)
		if err != nil {
			return nil, err
		}
		out = append(out, Swap{Placeholder: s.Placeholder, Hosts: s.Hosts, Header: s.Header, Format: s.Format, value: buf})
	}
	return out, nil
}

// SwapUpstream wraps up so that plain HTTP requests to a VM named in swaps get
// their placeholder replaced by the real value before the end-to-end layer
// encrypts them, and a response with the real value of any of swaps gets it
// removed. Streams to other destinations are untouched.
func SwapUpstream(up Upstream, swaps []Swap) Upstream {
	return SwapPortUpstream(up, swaps, 0)
}

// SwapPortUpstream is SwapUpstream for the programs that use the port local on
// 127.0.0.1 (see ServeVMPort) instead of a proxy.
func SwapPortUpstream(up Upstream, swaps []Swap, local int) Upstream {
	if len(swaps) == 0 {
		return up
	}
	return func(host string, port int) (net.Conn, error) {
		name := strings.TrimSuffix(strings.ToLower(host), ".") // as the router reads it
		var rules []Swap
		for _, s := range swaps {
			for _, h := range s.Hosts {
				if h == name {
					rules = append(rules, s)
					break
				}
			}
		}
		out, err := up(host, port)
		if err != nil || len(rules) == 0 {
			return out, err
		}
		return swapConn(out, swapDest{name, port, local}, rules, swaps), nil
	}
}

// swapConn returns the workload's end of a stream whose requests and
// responses are read as HTTP, with the credential put into requests and
// removed from responses.
func swapConn(out net.Conn, dest swapDest, rules, all []Swap) net.Conn {
	a, b := net.Pipe()
	sent := make(chan *http.Request, 256) // requests awaiting their response, in order
	done := make(chan struct{})           // closed when no response will be read anymore
	closeBoth := func() { out.Close(); b.Close() }
	go func() {
		lim := &httphead.Limit{R: b}
		br := bufio.NewReaderSize(lim, 32<<10)
		defer close(sent) // the response side finishes what is in flight
		for {
			lim.N = maxSwapHead
			req, err := http.ReadRequest(br)
			lim.N = 1 << 62 // the limit is for the head, not for the body
			if err != nil {
				if !errors.Is(err, io.EOF) {
					Logf("credential swap: not plain HTTP, closing: %v", err)
					closeBoth()
				}
				return
			}
			if why := swapRequest(req, dest, rules, all); why != "" {
				Logf("credential swap: audit=true refused: %s", why)
				closeBoth()
				return
			}
			select {
			case sent <- req:
			case <-done:
				return
			}
			if err := req.Write(out); err != nil {
				closeBoth()
				return
			}
		}
	}()
	go func() {
		defer close(done)
		defer closeBoth()
		in := &httphead.Input{Source: out}
		ro := bufio.NewReader(in)
		// A server may know the credential of another VM too, so the values
		// of all swaps are removed, not only those of dest.
		var echoes []scrub.Swap
		for _, s := range rules {
			echoes = append(echoes, scrub.Swap{Real: s.string(), Placeholder: s.Placeholder, Name: s.Header})
		}
		for _, s := range all {
			echoes = append(echoes, scrub.Swap{Real: s.string(), Name: s.Header, Unsent: true})
		}
		for req := range sent {
			if _, err := ro.Peek(1); err != nil {
				return
			}
			// Another error means a closed stream, whose response may be here already.
			if err := out.SetReadDeadline(time.Now().Add(swapHeadTimeout)); errors.Is(err, os.ErrNoDeadline) {
				Logf("credential swap: cannot limit the time of a response: %v", err)
				return
			}
			resp, err := httphead.ReadResponse(ro, in, req, httphead.DefaultMaxBytes)
			if err != nil {
				Logf("credential swap: audit=true refused: a malformed, oversized or slow response head")
				return
			}
			out.SetReadDeadline(time.Time{}) // a body may take as long as it needs
			if resp.StatusCode == http.StatusSwitchingProtocols {
				// No request asked for one, and nothing after it can be checked.
				Logf("credential swap: audit=true refused: the server tried to switch protocols")
				resp.Body.Close()
				return
			}
			if why := scrub.Response(resp, echoes, func(where, name string) {
				Logf("credential swap: audit=true the server sent a credential in %s; removed", where)
			}); why != "" {
				Logf("credential swap: audit=true refused: %s", why)
				resp.Body.Close()
				return
			}
			err = resp.Write(b)
			resp.Body.Close()
			if err != nil || resp.Close {
				return
			}
		}
	}()
	return a
}

// swapDest is the destination of a swapped stream: the VM's name and port, and
// the port on 127.0.0.1 the workload reached it through (0 for the proxies).
type swapDest struct {
	host  string
	port  int
	local int
}

// checkHost returns why the Host header names another site than d, or "" if it
// names d. A server may pick a site by Host, so any other name could take the
// credential to a site the policy does not name. The port is optional, as in
// the router's check. A program on a local port knows the VM only as
// 127.0.0.1 or localhost, so that stream accepts these names too.
func (d swapDest) checkHost(header string) string {
	for i := 0; i < len(header); i++ {
		if header[i] >= 0x80 { // case folding maps some of these to ASCII
			return "the Host header is not ASCII"
		}
	}
	h, p, hasPort := strings.Cut(header, ":")
	onLocal := d.local != 0 && p == strconv.Itoa(d.local)
	ok := false
	switch strings.TrimSuffix(strings.ToLower(h), ".") {
	case d.host:
		ok = !hasPort || p == strconv.Itoa(d.port) || onLocal
	case "127.0.0.1", "localhost":
		ok = d.local != 0 && !hasPort || onLocal
	}
	if !ok {
		return fmt.Sprintf("the Host header does not name %s", Describe(d.host, d.port))
	}
	return ""
}

// swapRequest puts the real value into req and reports why the request must be
// refused instead, if it must: a Host header or a request target that names
// another site, a protocol switch the agent cannot follow, or a placeholder
// anywhere but the header the rule names.
func swapRequest(req *http.Request, dest swapDest, rules, all []Swap) string {
	if req.Method == http.MethodConnect || scrub.AsksUpgrade(req.Header) {
		return "protocol switches are not allowed on a swapped route"
	}
	// A target in absolute form, or with two slashes in front, encoded or not,
	// names a site of its own.
	if !scrub.PathTarget(req) {
		return "the request target must be a path"
	}
	// Before any real value is read: nothing below may run for another site.
	if why := dest.checkHost(req.Host); why != "" {
		return why
	}
	// Responses must be readable (not compressed) and in step with requests
	// (no interim 100 Continue).
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Del("Expect")
	for _, r := range rules {
		vals := req.Header.Values(r.Header)
		for i, v := range vals {
			if !strings.Contains(v, r.Placeholder) {
				continue
			}
			if r.Format != "" {
				vals = []string{strings.Replace(r.Format, "{secret}", r.string(), 1)}
				req.Header[http.CanonicalHeaderKey(r.Header)] = vals
				break
			}
			vals[i] = strings.ReplaceAll(v, r.Placeholder, r.string())
		}
	}
	// A placeholder left anywhere else is in the URL or the wrong header.
	for _, r := range all {
		if strings.Contains(req.RequestURI, r.Placeholder) {
			return fmt.Sprintf("a placeholder may only travel in the %s header", r.Header)
		}
		for k, vals := range req.Header {
			for _, v := range vals {
				if strings.Contains(v, r.Placeholder) && !strings.EqualFold(k, r.Header) {
					return fmt.Sprintf("a placeholder may only travel in the %s header", r.Header)
				}
			}
		}
	}
	return ""
}
