package router

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"sync"
	"time"
)

// Lifetimes. The CA lives as long as its VM (its key exists only in router
// memory and dies with the VM); leaves are short so a cached one never
// outlives its welcome.
const (
	inspectCALifetime   = 365 * 24 * time.Hour
	inspectLeafLifetime = 24 * time.Hour
	inspectLeafRefresh  = time.Hour // mint a new leaf when less than this is left
	maxCachedLeaves     = 1024
)

// inspectCA is one VM's certificate authority for read_only egress. The
// guest trusts its certificate (and only through that VM's trust bundle); the
// router mints a leaf for the exact host the guest asked for. The private key
// is never written to disk. Recovery also retains it in the root helper's
// private memory, so the surviving guest keeps the same trust bundle.
type inspectCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte // the certificate only

	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

func newInspectCA(vm string) (*inspectCA, error) {
	key, serial, err := newKeyAndSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Scuro egress inspection CA (" + vm + ")", Organization: []string{"Scuro"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(inspectCALifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &inspectCA{
		cert: cert, key: key,
		pem:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		leaves: map[string]*tls.Certificate{},
	}, nil
}

// newKeyAndSerial makes a P-256 key and a certificate serial number.
func newKeyAndSerial() (*ecdsa.PrivateKey, *big.Int, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, nil, err
	}
	return key, serial, nil
}

func newSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

// leaf returns a server certificate for exactly host.
func (c *inspectCA) leaf(host string) (*tls.Certificate, error) {
	if host == "" {
		return nil, errors.New("no host")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if l := c.leaves[host]; l != nil && time.Until(l.Leaf.NotAfter) > inspectLeafRefresh {
		return l, nil
	}
	key, serial, err := newKeyAndSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(inspectLeafLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	l := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}
	if len(c.leaves) >= maxCachedLeaves {
		c.leaves = map[string]*tls.Certificate{}
	}
	c.leaves[host] = l
	return l, nil
}

// InspectCA returns the VM's inspection CA, making it on first use. The VM
// registry makes a new router.VM for every start, so a restarted VM gets a
// new CA.
func (v *VM) InspectCA() (*inspectCA, error) {
	v.caOnce.Do(func() { v.ca, v.caErr = newInspectCA(v.Name) })
	return v.ca, v.caErr
}
