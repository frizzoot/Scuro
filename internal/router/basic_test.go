package router

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"scuro/internal/credential"
	"scuro/internal/policy"
)

const basicPolicy = `{"version":1,"name":"ro","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},"network":{"egress":[{"host":"example.com","ports":[443],"access":"full"}],"secrets":[{"name":"login","type":"username_password","env":"SERVICE_LOGIN","hosts":["example.com"],"header":"Authorization","format":"Basic {secret}"}]}}`

type basicSecrets struct {
	fakeSecrets
	record credential.Record
}

func (s basicSecrets) ResolveBasic(name string, owner int) (credential.BasicAuth, error) {
	if owner != s.owner || name != "login" {
		return credential.BasicAuth{}, errors.New("not allowed")
	}
	return s.record.BasicValue()
}

func TestHTTPBasicTLSHeaderPlaceholderAndRotation(t *testing.T) {
	h := newROWith(t, basicPolicy)
	p, _ := credential.NewUsernamePassword("DUMMY-USER", "DUMMY-PASSWORD")
	h.r.Secrets = basicSecrets{fakeSecrets: fakeSecrets{owner: 1005}, record: p}
	ph := h.vm.Placeholders()[0]
	env, swaps, err := h.r.GuestSecrets(h.vm)
	if err != nil || len(swaps) != 0 || len(env) != 1 || env[0] != "SERVICE_LOGIN="+ph {
		t.Fatal("pair was delivered to guest")
	}
	c, br := h.guestTo(t, "example.com")
	defer c.Close()
	for _, input := range []string{"Basic " + ph, "Basic " + base64.StdEncoding.EncodeToString([]byte(ph+":"))} {
		resp := send(t, c, br, fmt.Sprintf("GET /echo HTTP/1.1\r\nHost: example.com\r\nAuthorization: %s\r\n\r\n", input))
		out := body(resp)
		auth, _ := p.BasicValue()
		if resp.StatusCode != 200 || h.lastReq.Load().Header.Get("Authorization") != "Basic "+auth.Token {
			t.Fatal("Basic was not built from the pair")
		}
		if strings.Contains(out, auth.Token) || strings.Contains(resp.Header.Get("X-Echo"), auth.Token) {
			t.Fatal("encoded credential echoed")
		}
	}
	p.Fields.Password = "DUMMY-ROTATED"
	h.r.Secrets = basicSecrets{fakeSecrets: fakeSecrets{owner: 1005}, record: p}
	resp := send(t, c, br, fmt.Sprintf("GET /after HTTP/1.1\r\nHost: example.com\r\nAuthorization: Basic %s\r\n\r\n", ph))
	body(resp)
	auth, _ := p.BasicValue()
	if h.lastReq.Load().Header.Get("Authorization") != "Basic "+auth.Token {
		t.Fatal("next request did not use new password")
	}
	h.r.Secrets = fakeSecrets{owner: 1005}
	resp = send(t, c, br, fmt.Sprintf("GET /after HTTP/1.1\r\nHost: example.com\r\nAuthorization: Basic %s\r\n\r\n", ph))
	if resp.StatusCode != 403 {
		t.Fatal("wrong record type did not fail closed")
	}
	body(resp)
}

func TestHTTPBasicPolicyRequiresExplicitHostOnlyUse(t *testing.T) {
	for _, doc := range []string{
		strings.Replace(basicPolicy, `"Basic {secret}"`, `"Bearer {secret}"`, 1),
		strings.Replace(basicPolicy, `"Authorization"`, `"X-Api-Key"`, 1),
		strings.Replace(basicPolicy, `"hosts":["example.com"]`, `"hosts":["host.scuro"]`, 1),
		strings.Replace(basicPolicy, `"hosts":["example.com"]`, `"verify":true`, 1),
	} {
		if _, err := policy.Parse([]byte(doc)); err == nil {
			t.Fatal("unsupported pair delivery accepted")
		}
	}
}

func TestHTTPBasicRefusesUnverifiedTLSBeforeUpstreamRequest(t *testing.T) {
	h := newROWith(t, basicPolicy)
	p, _ := credential.NewUsernamePassword("dummy-user", "dummy-password")
	h.r.Secrets = basicSecrets{fakeSecrets: fakeSecrets{owner: 1005}, record: p}
	h.r.UpstreamTLS = nil // System roots do not trust the test server.
	if _, err := h.tlsGuest(t, "example.com", "example.com"); err == nil {
		t.Fatal("untrusted upstream certificate accepted")
	}
	if h.hits.Load() != 0 {
		t.Fatal("request reached upstream before verification")
	}
}
