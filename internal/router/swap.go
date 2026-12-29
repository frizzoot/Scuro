package router

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"scuro/internal/credential"
	"scuro/internal/policy"
	"scuro/internal/proto"
	"scuro/internal/scrub"
)

// SecretStore resolves single-value secrets and explicitly declared Basic logins
// held on the host, enforcing the binding's type requirement. It returns the
// value of the secret called name for a VM owned by host user owner, or an
// error if there is no such secret or it belongs to someone else. The daemon
// implements it; it reads the current value on every call, so changing a
// secret takes effect on the next request.
type SecretStore interface {
	ResolveHeader(name string, owner int, expected credential.Kind) (string, error)
	ResolveBasic(name string, owner int) (credential.BasicAuth, error)
}

// needsInspection reports whether a stream to host:port that policy allows
// must be read by the router: it is a read_only destination, or a credential
// may be swapped into requests to it.
func needsInspection(vm *VM, host string, port int) bool {
	access := hostAccess(vm.Pol(), host, port)
	if access == "" {
		return false
	}
	return access == policy.AccessReadOnly || len(secretsFor(vm.Policy, host)) > 0
}

// Placeholders returns the placeholder for each of the VM's secret rules (same
// order as the policy), made on first use. A placeholder is random, per VM
// and per start, and worth nothing to anyone who sees it.
func (v *VM) Placeholders() []string {
	v.phOnce.Do(func() {
		for range v.Policy.Network.Secrets {
			var b [16]byte
			if _, err := rand.Read(b[:]); err != nil {
				panic("router: no randomness: " + err.Error()) // never send a guessable placeholder
			}
			v.placeholders = append(v.placeholders, "scuro-"+hex.EncodeToString(b[:]))
		}
	})
	return v.placeholders
}

// GuestSecrets is what the guest agent gets at boot: the environment entries
// for the workload (a placeholder per swap rule, or the real value for a
// verify rule) and the swaps the agent itself makes for VM-to-VM requests.
// The real value of a VM swap goes to the agent, never to the workload.
func (r *Router) GuestSecrets(v *VM) (env []string, swaps []proto.VMSwap, err error) {
	for i, s := range v.Policy.Network.Secrets {
		vm := len(s.Hosts) > 0 && strings.HasSuffix(s.Hosts[0], policy.VMDomain) && s.Hosts[0] != policy.HostDomain
		if s.Type == credential.UsernamePassword && (s.Verify || vm) {
			return nil, nil, fmt.Errorf("secret %q: Login details stay on the host for HTTPS HTTP Basic sign-in", s.Name)
		}
		if !s.Verify && !vm {
			env = append(env, s.Env+"="+v.Placeholders()[i])
			continue
		}
		if r.Secrets == nil {
			return nil, nil, fmt.Errorf("secret %q is not available", s.Name)
		}
		real, err := r.Secrets.ResolveHeader(s.Name, v.Owner, s.Type)
		if err != nil {
			return nil, nil, fmt.Errorf("secret %q: %w", s.Name, err)
		}
		if s.Verify {
			env = append(env, s.Env+"="+real)
			continue
		}
		env = append(env, s.Env+"="+v.Placeholders()[i])
		swaps = append(swaps, proto.VMSwap{Placeholder: v.Placeholders()[i], Value: []byte(real), Hosts: s.Hosts, Header: s.Header, Format: s.Format})
	}
	return env, swaps, nil
}

// swapCredentials puts the real value of every secret that applies to host
// into req, and refuses (returns why) a request that would otherwise carry a
// placeholder anywhere it does not belong. It never lets a placeholder reach
// the server of a rule that was meant to swap it: a secret that cannot be
// read refuses the request.
func (r *Router) swapCredentials(vm *VM, host string, req *http.Request, log *slog.Logger) (string, []scrub.Swap) {
	rules := vm.Policy.Network.Secrets
	if len(rules) == 0 {
		return "", nil
	}
	var done []scrub.Swap
	phs := vm.Placeholders()
	allowed := map[int]bool{}
	for _, i := range secretsFor(vm.Policy, host) {
		allowed[i] = true
	}
	for i, rule := range rules {
		if !allowed[i] {
			continue
		}
		vals := req.Header.Values(rule.Header)
		found := false
		for _, v := range vals {
			encodedPlaceholder := rule.Type == credential.UsernamePassword && len(v) >= 6 && strings.EqualFold(v[:6], "Basic ") && v[6:] == base64.StdEncoding.EncodeToString([]byte(phs[i]+":"))
			if strings.Contains(v, phs[i]) || encodedPlaceholder {
				found = true
			}
		}
		if !found {
			continue
		}
		if r.Secrets == nil {
			return fmt.Sprintf("secret %q is not available", rule.Name), nil
		}
		var real string
		var err error
		if rule.Type == credential.UsernamePassword {
			if !strings.EqualFold(rule.Header, "Authorization") || rule.Format != "Basic {secret}" || strings.HasSuffix(host, policy.VMDomain) || rule.Verify {
				return "Login needs an HTTPS HTTP Basic rule", nil
			}
			var auth credential.BasicAuth
			auth, err = r.Secrets.ResolveBasic(rule.Name, vm.Owner)
			real = auth.Token
			if err == nil {
				done = append(done, scrub.Swap{Real: auth.Username, Placeholder: phs[i], Name: rule.Name, Login: true}, scrub.Swap{Real: auth.Password, Placeholder: phs[i], Name: rule.Name})
			}
		} else {
			real, err = r.Secrets.ResolveHeader(rule.Name, vm.Owner, rule.Type)
		}
		if err != nil {
			log.Warn("credential swap: secret unavailable", "secret", rule.Name, "err", err)
			return fmt.Sprintf("secret %q is not available (set it with: scuro secret set %s)", rule.Name, rule.Name), nil
		}
		if rule.Format != "" {
			req.Header.Set(rule.Header, strings.Replace(rule.Format, "{secret}", real, 1))
		} else {
			for j, v := range vals {
				vals[j] = strings.ReplaceAll(v, phs[i], real)
			}
			req.Header[http.CanonicalHeaderKey(rule.Header)] = vals
		}
		done = append(done, scrub.Swap{Real: real, Placeholder: phs[i], Name: rule.Name})
		log.Info("credential swapped", "secret", rule.Name, "header", rule.Header)
	}
	// Whatever placeholder is still in the request is in a place or going to
	// a host it was not meant for: the URL, another header, or a host that
	// has no rule for it. Refuse and say so; a guest that does this is
	// either confused or trying to leak.
	where := func(i int) string {
		return fmt.Sprintf("the placeholder of secret %q may only be sent in the %s header to %s", rules[i].Name, rules[i].Header, strings.Join(rules[i].Hosts, ", "))
	}
	for i, ph := range phs {
		if strings.Contains(req.RequestURI, ph) {
			return where(i), nil
		}
		for _, vals := range req.Header {
			for _, v := range vals {
				if strings.Contains(v, ph) {
					return where(i), nil
				}
			}
		}
	}
	return "", done
}

// minSharedSecret is the length from which a secret of another VM is removed
// from a response. The VM sees that a value was removed, so a server that sends
// it guesses could confirm a short password of another user this way.
const minSharedSecret = 16

// unsentSecrets returns the real values that a response from host must not
// carry to vm although this connection may not have sent them: those of vm's
// own rules, if one of them is for host, and those the other running VMs may
// send to host. It returns none for a host that no credential goes to. A value
// that cannot be read is left out: this connection has not used it, and the
// secret of another VM must not decide whether vm gets its response.
func (r *Router) unsentSecrets(vm *VM, host string) []scrub.Swap {
	if r.Secrets == nil {
		return nil
	}
	type held struct {
		name  string
		owner int
	}
	var out []scrub.Swap
	seen := map[held]bool{}
	add := func(v *VM, i, atLeast int, refuseEncoded bool) {
		rule := v.Policy.Network.Secrets[i]
		// The workload of a verify rule holds the real value itself.
		k := held{rule.Name, v.Owner}
		if rule.Verify || seen[k] {
			return
		}
		seen[k] = true
		var reals []string
		if rule.Type == credential.UsernamePassword {
			// Not the user name: it can be an ordinary word.
			if auth, err := r.Secrets.ResolveBasic(rule.Name, v.Owner); err == nil {
				reals = []string{auth.Token, auth.Password}
			}
		} else if real, err := r.Secrets.ResolveHeader(rule.Name, v.Owner, rule.Type); err == nil {
			reals = []string{real}
		}
		for _, real := range reals {
			if real != "" && len(real) >= atLeast {
				out = append(out, scrub.Swap{Real: real, Name: rule.Name, Unsent: true, RefuseEncoded: refuseEncoded})
			}
		}
	}
	if len(secretsFor(vm.Policy, host)) > 0 {
		for i := range vm.Policy.Network.Secrets {
			add(vm, i, 1, true)
		}
	}
	for _, v := range r.VMs.Running() {
		if v == vm || v.Policy == nil {
			continue
		}
		for _, i := range secretsFor(v.Policy, host) {
			add(v, i, minSharedSecret, false)
		}
	}
	return out
}
