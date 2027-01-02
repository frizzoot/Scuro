package agent

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"scuro/internal/proto"
	"scuro/internal/workload"
)

// Where the trust bundles go. /run is a tmpfs; the image stays read-only and
// verity-protected. The files belong to root and the workload can only read
// them.
const (
	TrustDir        = "/run/scuro-ca"
	SystemBundle    = "/etc/ssl/certs/ca-certificates.crt"
	inspectCAName   = "inspect-ca.pem"
	trustBundleName = "ca-bundle.pem"
)

// TrustEnv is added to the workload's environment by InstallInspectCA, so
// common clients trust the router's inspection CA for read_only egress rules.
var TrustEnv []string

// SecretEnv holds what the router gave this VM for the workload's environment,
// as KEY=VALUE: the placeholders of credential swaps, and the real value of
// each secret that this VM checks itself (verify in the policy).
var SecretEnv []string

// SessionEnv is the part of SecretEnv for the login sessions of a machine: only
// the variables that the router names as placeholders. Set by FetchInspectCA.
var SessionEnv []string

// parseSecretEnv checks entries from the router before they go into the
// workload's environment.
func parseSecretEnv(in []string) ([]string, error) {
	if len(in) > 64 {
		return nil, errors.New("too many placeholders")
	}
	for _, e := range in {
		k, _, ok := strings.Cut(e, "=")
		if !ok || k == "" || len(e) > 512 || strings.ContainsAny(e, "\x00\r\n") || strings.ContainsAny(k, " \t") || k[0] >= '0' && k[0] <= '9' {
			return nil, fmt.Errorf("bad placeholder entry %q", k)
		}
	}
	return in, nil
}

// PolicyPorts are the local ports the router says the policy opens, checked by
// FetchInspectCA. The agent listens on them next to the image's vm_ports.
var PolicyPorts []workload.VMPort

// HostLogin is the owner's account the router gave, checked by
// FetchInspectCA; a machine whose root is its vault makes it on its first
// start. nil when the host gave none.
var HostLogin *proto.Login

func checkPolicyPorts(in []proto.LocalPort) ([]workload.VMPort, error) {
	if len(in) > 64 {
		return nil, errors.New("too many local ports")
	}
	var out []workload.VMPort
	seen := map[int]bool{1080: true, 3128: true}
	for _, p := range in {
		if p.Local < 1 || p.Local > 65535 || p.Port < 1 || p.Port > 65535 || !workload.ValidName(p.VM) || seen[p.Local] {
			return nil, fmt.Errorf("bad local port from the router: %+v", p)
		}
		seen[p.Local] = true
		out = append(out, workload.VMPort{Local: p.Local, VM: p.VM, Port: p.Port})
	}
	return out, nil
}

func askInspectCA(dial func() (net.Conn, error), req proto.ConnectRequest) (*proto.CAReply, error) {
	c, err := dial()
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := proto.Write(c, proto.TypeConnectRequest, req); err != nil {
		return nil, err
	}
	var rep proto.CAReply
	if err := proto.Read(c, proto.TypeCAReply, &rep); err != nil {
		return nil, fmt.Errorf("no inspection CA from the router (an older router?): %w", err)
	}
	return &rep, nil
}

// FetchInspectCA asks the router for this VM's inspection CA certificate. A
// router that has inspection off, or is too old to know the request, answers
// with a refusal or just closes: the caller carries on without it, and
// read_only rules fail closed (the client cannot verify the router's
// certificate).
func FetchInspectCA(dial func() (net.Conn, error)) ([]byte, []string, []proto.VMSwap, error) {
	rep, err := askInspectCA(dial, proto.ConnectRequest{CA: true, NamePlaceholders: true})
	if err != nil {
		// v0.1.0-alpha.1 refuses the request. Without the names, no secret goes into
		// the login sessions of a machine.
		rep, err = askInspectCA(dial, proto.ConnectRequest{CA: true})
	}
	if err != nil {
		return nil, nil, nil, err
	}
	if rep.Code != proto.CodeOK {
		return nil, nil, nil, fmt.Errorf("the router did not give an inspection CA: %s", rep.Code)
	}
	env, err := parseSecretEnv(rep.Env)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := checkSwaps(rep.Swaps); err != nil {
		return nil, nil, nil, err
	}
	ports, err := checkPolicyPorts(rep.Ports)
	if err != nil {
		return nil, nil, nil, err
	}
	PolicyPorts = ports
	SessionEnv = placeholderEnv(env, rep.Placeholders)
	HostLogin = nil
	if rep.Login != nil {
		if err := rep.Login.Validate(); err != nil {
			Logf("WARNING: the host's login account for this machine is unusable: %v", err)
		} else {
			HostLogin = rep.Login
		}
	}
	return []byte(rep.PEM), env, rep.Swaps, nil
}

// maxBundle is far above the size of any system's bundle of public CAs.
const maxBundle = 16 << 20

// joinPEM puts b behind a. A file that a user edited may lack its last line
// break, and then the first certificate of b would be lost.
func joinPEM(a, b []byte) []byte {
	out := append([]byte(nil), a...)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	return append(out, b...)
}

// InstallInspectCA writes the CA certificate and a trust bundle (the system's
// public roots plus the CA) under dir, and sets TrustEnv to point common
// clients at them. caPEM must hold exactly one CA certificate.
func InstallInspectCA(caPEM []byte, dir, systemBundle string) error {
	block, rest := pem.Decode(caPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) > 0 {
		return errors.New("inspection CA: not exactly one PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !cert.IsCA {
		return errors.New("inspection CA: not a CA certificate")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		return err
	}
	caPath := filepath.Join(dir, inspectCAName)
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		return err
	}
	bundle := caPEM
	if sys, err := readLimited(systemBundle, maxBundle); err == nil {
		bundle = joinPEM(sys, caPEM)
	} else {
		Logf("WARNING: no system CA bundle at %s; hosts behind full rules will fail TLS verification (add ca-certificates to the image)", systemBundle)
	}
	bundlePath := filepath.Join(dir, trustBundleName)
	if err := os.WriteFile(bundlePath, bundle, 0o644); err != nil {
		return err
	}
	for _, path := range []string{caPath, bundlePath} {
		if err := os.Chmod(path, 0o644); err != nil {
			return err
		}
	}
	TrustEnv = []string{
		"SSL_CERT_FILE=" + bundlePath,
		"CURL_CA_BUNDLE=" + bundlePath,
		"REQUESTS_CA_BUNDLE=" + bundlePath,
		"GIT_SSL_CAINFO=" + bundlePath,
		"CARGO_HTTP_CAINFO=" + bundlePath,
		"NODE_EXTRA_CA_CERTS=" + caPath, // adds to Node's own roots
	}
	return nil
}
