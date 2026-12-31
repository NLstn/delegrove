package main

import (
	"bytes"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/broker"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/publicationwire"
)

var invalid = errors.New("invalid dedicated publication configuration")
var roleNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

type config struct {
	Role                      model.PublicationRole
	DatabaseRole              string
	Binding                   string
	Address                   string
	Origin                    string `json:",omitempty"`
	ServerCertificateFile     string
	ServerKeyFile             string
	ServerCAFile              string
	ClientCAFile              string
	OppositePublicationCAFile string
	ManagementCAFile          string
	ControllerCAFile          string
	OneShotCAFile             string
	TransferCAFile            string
	InteractiveCAFile         string
	VaultOrigin               string
	VaultMount                string
	VaultCAFile               string
	VaultTokenFile            string
	PolicyFile                string
	ResultKeyringFile         string
	AppKeys                   map[string]string `json:",omitempty"`
}
type startup struct {
	policy     broker.Policy
	keys       artifact.ResultKeyring
	appKeys    map[int64]*rsa.PrivateKey
	verifier   *publicationwire.Verifier
	serverTLS  *tls.Config
	vaultRoots *x509.CertPool
}

func (s *startup) clearKeys() {
	for _, v := range s.keys.Keys {
		clear(v)
	}
	s.keys.Keys = nil
	s.appKeys = nil
}

func boundedFile(path string, limit int64, secret bool) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, invalid
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, invalid
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > limit || secret && st.Mode().Perm()&0077 != 0 {
		return nil, invalid
	}
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || len(raw) == 0 || int64(len(raw)) > limit {
		clear(raw)
		return nil, invalid
	}
	return raw, nil
}
func readJSON[T any](path string, secret bool) (T, error) {
	var empty T
	raw, e := boundedFile(path, 256<<10, secret)
	if e != nil {
		return empty, e
	}
	defer clear(raw)
	v, e := env.DecodeStrict[T](bytes.NewReader(raw))
	if e != nil {
		return empty, invalid
	}
	return v, nil
}
func privateAddress(raw string) bool {
	host, port, e := net.SplitHostPort(raw)
	if e != nil {
		return false
	}
	ip := net.ParseIP(host)
	n, e := strconv.Atoi(port)
	return e == nil && n > 0 && n <= 65535 && ip != nil && (ip.IsPrivate() || ip.IsLoopback()) && raw == net.JoinHostPort(ip.String(), strconv.Itoa(n))
}
func privateOrigin(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && u.Scheme == "https" && u.User == nil && u.Path == "" && u.RawPath == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.Opaque == "" && privateAddress(u.Host) && u.String() == raw
}
func readConfig(path string) (config, error) { return readPodConfig(path, "") }
func readPodConfig(path, podIP string) (config, error) {
	c, e := readJSON[config](path, true)
	if e != nil {
		return config{}, e
	}
	if podIP != "" {
		// Only the trusted Pod's canonical private IP can complete a
		// deployment template; the certificate's explicit private Service
		// origin remains the independent verification target.
		ip := net.ParseIP(podIP)
		if c.Address != "" || ip == nil || !ip.IsPrivate() || ip.String() != podIP || !privateOrigin(c.Origin) {
			return config{}, invalid
		}
		u, _ := url.Parse(c.Origin)
		if !net.ParseIP(u.Hostname()).IsPrivate() {
			return config{}, invalid
		}
		c.Address = net.JoinHostPort(ip.String(), u.Port())
	}
	if e = c.validate(); e != nil {
		return config{}, e
	}
	return c, nil
}
func (c config) validate() error {
	if (c.Role != model.PublicationApprover && c.Role != model.PublicationPublisher) || !roleNamePattern.MatchString(c.DatabaseRole) || !model.ValidExecutionBinding(c.Binding) || !privateAddress(c.Address) || !privateOrigin(c.VaultOrigin) || c.VaultMount == "" || len(c.AppKeys) > 16 {
		return invalid
	}
	if c.Origin != "" {
		_, port, e := net.SplitHostPort(c.Address)
		u, ue := url.Parse(c.Origin)
		if e != nil || ue != nil || !privateOrigin(c.Origin) || u.Port() != port {
			return invalid
		}
	}
	if (c.Role == model.PublicationApprover && len(c.AppKeys) != 0) || (c.Role == model.PublicationPublisher && len(c.AppKeys) == 0) {
		return invalid
	}
	seen := map[string]bool{}
	for _, path := range []string{c.ServerCertificateFile, c.ServerKeyFile, c.ServerCAFile, c.ClientCAFile, c.OppositePublicationCAFile, c.ManagementCAFile, c.ControllerCAFile, c.OneShotCAFile, c.TransferCAFile, c.InteractiveCAFile, c.VaultCAFile, c.VaultTokenFile, c.PolicyFile, c.ResultKeyringFile} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || seen[path] {
			return invalid
		}
		seen[path] = true
	}
	for id, path := range c.AppKeys {
		n, e := strconv.ParseInt(id, 10, 64)
		if e != nil || n <= 0 || strconv.FormatInt(n, 10) != id || !filepath.IsAbs(path) || filepath.Clean(path) != path || seen[path] {
			return invalid
		}
		seen[path] = true
	}
	return nil
}
func readCAs(path string) ([]*x509.Certificate, error) {
	raw, e := boundedFile(path, 64<<10, false)
	if e != nil {
		return nil, e
	}
	var certs []*x509.Certificate
	for len(bytes.TrimSpace(raw)) != 0 {
		b, rest := pem.Decode(raw)
		if b == nil || b.Type != "CERTIFICATE" || len(b.Headers) != 0 || len(certs) >= 16 {
			return nil, invalid
		}
		c, e := x509.ParseCertificate(b.Bytes)
		if e != nil || !c.IsCA || !c.BasicConstraintsValid || c.KeyUsage&x509.KeyUsageCertSign == 0 || time.Now().Before(c.NotBefore) || !time.Now().Add(time.Hour).Before(c.NotAfter) {
			return nil, invalid
		}
		certs = append(certs, c)
		raw = rest
	}
	if len(certs) == 0 {
		return nil, invalid
	}
	return certs, nil
}
func readCA(path string) (*x509.Certificate, error) {
	cs, e := readCAs(path)
	if e != nil || len(cs) != 1 {
		return nil, invalid
	}
	return cs[0], nil
}
func caPool(cs []*x509.Certificate) *x509.CertPool {
	out := x509.NewCertPool()
	for _, c := range cs {
		out.AddCert(c)
	}
	return out
}
func (c config) serverIdentity() (tls.Certificate, error) {
	var empty tls.Certificate
	cert, e := boundedFile(c.ServerCertificateFile, 64<<10, false)
	if e != nil {
		return empty, e
	}
	key, e := boundedFile(c.ServerKeyFile, 64<<10, true)
	if e != nil {
		return empty, e
	}
	defer clear(key)
	identity, e := tls.X509KeyPair(cert, key)
	if e != nil || len(identity.Certificate) == 0 {
		return empty, invalid
	}
	leaf, e := x509.ParseCertificate(identity.Certificate[0])
	if e != nil || leaf.IsCA || time.Now().Before(leaf.NotBefore) || !time.Now().Add(time.Hour).Before(leaf.NotAfter) || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return empty, invalid
	}
	cs, e := readCAs(c.ServerCAFile)
	if e != nil {
		return empty, e
	}
	intermediates := x509.NewCertPool()
	for _, der := range identity.Certificate[1:] {
		i, e := x509.ParseCertificate(der)
		if e != nil {
			return empty, invalid
		}
		intermediates.AddCert(i)
	}
	host, _, _ := net.SplitHostPort(c.Address)
	if c.Origin != "" {
		u, _ := url.Parse(c.Origin)
		host = u.Hostname()
	}
	if _, e = leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: caPool(cs), Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); e != nil {
		return empty, invalid
	}
	return identity, nil
}
func readRSA(path string) (*rsa.PrivateKey, error) {
	raw, e := boundedFile(path, 16<<10, true)
	if e != nil {
		return nil, e
	}
	defer clear(raw)
	b, rest := pem.Decode(raw)
	if b == nil || len(bytes.TrimSpace(rest)) != 0 || len(b.Headers) != 0 {
		return nil, invalid
	}
	defer clear(b.Bytes)
	var key *rsa.PrivateKey
	switch b.Type {
	case "RSA PRIVATE KEY":
		key, e = x509.ParsePKCS1PrivateKey(b.Bytes)
	case "PRIVATE KEY":
		var parsed any
		parsed, e = x509.ParsePKCS8PrivateKey(b.Bytes)
		key, _ = parsed.(*rsa.PrivateKey)
	default:
		return nil, invalid
	}
	if e != nil || key == nil || key.N == nil || key.N.BitLen() < 2048 || key.N.BitLen() > 4096 || key.Validate() != nil {
		return nil, invalid
	}
	return key, nil
}
func (c config) load() (startup, error) {
	var out startup
	if c.validate() != nil {
		return out, invalid
	}
	policy, e := readJSON[broker.Policy](c.PolicyFile, true)
	if e != nil || broker.ValidatePolicy(policy) != nil {
		return out, invalid
	}
	apps := map[int64]bool{}
	for _, b := range policy.Bindings {
		if b.Provider == "github-publication-app" {
			for _, m := range b.Mappings {
				for _, r := range m.GitHubRepositories {
					apps[r.AppID] = true
				}
			}
		}
	}
	if len(apps) == 0 {
		return out, invalid
	}
	out.policy = policy
	out.appKeys = map[int64]*rsa.PrivateKey{}
	if c.Role == model.PublicationPublisher {
		if len(apps) != len(c.AppKeys) {
			return out, invalid
		}
		for id, path := range c.AppKeys {
			n, _ := strconv.ParseInt(id, 10, 64)
			if !apps[n] {
				return out, invalid
			}
			key, e := readRSA(path)
			if e != nil {
				return out, e
			}
			for _, other := range out.appKeys {
				if other.PublicKey.Equal(&key.PublicKey) {
					return out, invalid
				}
			}
			out.appKeys[n] = key
		}
	}
	issuerFiles := []string{c.ClientCAFile, c.OppositePublicationCAFile, c.ManagementCAFile, c.ControllerCAFile, c.OneShotCAFile, c.TransferCAFile, c.InteractiveCAFile}
	var issuers []*x509.Certificate
	for _, path := range issuerFiles {
		v, e := readCA(path)
		if e != nil {
			return out, e
		}
		for _, prior := range issuers {
			if bytes.Equal(prior.RawSubjectPublicKeyInfo, v.RawSubjectPublicKeyInfo) {
				return out, invalid
			}
		}
		issuers = append(issuers, v)
	}
	out.verifier, e = publicationwire.NewVerifier(c.Binding, c.Role, issuers[0], issuers[1], issuers[2], issuers[3], issuers[4], issuers[5], issuers[6])
	if e != nil {
		return out, invalid
	}
	server, e := c.serverIdentity()
	if e != nil {
		return out, e
	}
	out.serverTLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: caPool(issuers[:1])}
	vaultCAs, e := readCAs(c.VaultCAFile)
	if e != nil {
		return out, e
	}
	out.vaultRoots = caPool(vaultCAs)
	vaultToken, e := boundedFile(c.VaultTokenFile, 4096, true)
	if e != nil {
		return out, e
	}
	empty := strings.TrimSpace(string(vaultToken)) == ""
	clear(vaultToken)
	if empty {
		return out, invalid
	}
	if _, e = broker.NewKV2WithRoots(c.VaultOrigin, c.VaultMount, c.VaultTokenFile, out.vaultRoots); e != nil {
		return out, invalid
	}
	out.keys, e = readJSON[artifact.ResultKeyring](c.ResultKeyringFile, true)
	if e != nil || artifact.ValidateResultKeyring(out.keys) != nil {
		out.clearKeys()
		return out, invalid
	}
	return out, nil
}
