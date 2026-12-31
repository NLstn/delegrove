package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	desktopConfirmEnv = "DESKTOP_QUALIFICATION_CONFIRM_DISPOSABLE"
	desktopCertEnv    = "DESKTOP_QUALIFICATION_TLS_CERT_FILE"
	desktopKeyEnv     = "DESKTOP_QUALIFICATION_TLS_KEY_FILE"
)

var (
	desktopQualificationInvalid = errors.New("desktop qualification requires explicit disposable direct TLS with managed owner management")
	desktopDNSLabel             = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

type desktopQualification struct {
	tls *tls.Config
}

// The first mounted adapter is deliberately restricted to reserved fixture
// hostnames. A later real deployment needs an independently qualified TLS
// passthrough or authenticated re-encryption path and ingress controls.
func desktopFixtureHost(raw string) (string, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || raw != "https://"+u.Host {
		return "", desktopQualificationInvalid
	}
	host := u.Hostname()
	if host != "localhost" && !strings.HasSuffix(host, ".test") {
		return "", desktopQualificationInvalid
	}
	if len(host) > 253 || net.ParseIP(host) != nil {
		return "", desktopQualificationInvalid
	}
	for _, s := range strings.Split(host, ".") {
		if !desktopDNSLabel.MatchString(s) {
			return "", desktopQualificationInvalid
		}
	}
	if p := u.Port(); p != "" {
		n, e := strconv.Atoi(p)
		if e != nil || n < 1 || n > 65535 || n == 443 || strconv.Itoa(n) != p || u.Host != host+":"+p {
			return "", desktopQualificationInvalid
		}
	} else if u.Host != host {
		return "", desktopQualificationInvalid
	}
	return host, nil
}

// Do not enable a disposable Desktop flow with an actual enterprise
// identity provider. The fixture issuer is either reserved DNS or a
// directly reachable loopback/private TLS endpoint.
func desktopFixtureIssuer(raw string) bool {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return false
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate()
	}
	host := u.Hostname()
	if host != "localhost" && !strings.HasSuffix(host, ".test") {
		return false
	}
	for _, s := range strings.Split(host, ".") {
		if !desktopDNSLabel.MatchString(s) {
			return false
		}
	}
	return true
}
func configuredDesktopQualification(get func(string) string) (*desktopQualification, error) {
	if get(desktopConfirmEnv) == "" && get(desktopCertEnv) == "" && get(desktopKeyEnv) == "" {
		return nil, nil
	}
	// Existing shared admission remains demo-only. The private owner
	// management binding does NOT become an assignment selected by clients.
	if get(desktopConfirmEnv) != "1" || (get("ALLOW_LOCAL_DEV") != "" && get("ALLOW_LOCAL_DEV") != "0") || get("SCHEMA_MANAGED_EXTERNALLY") != "1" || get("DATABASE_URL") == "" ||
		!desktopFixtureIssuer(get("OIDC_ISSUER_URL")) || get(managementConfirmEnv) != "1" ||
		(get("RUNNER_MODE") != "" && get("RUNNER_MODE") != "demo") ||
		(get("SHARED_EXECUTION_ADAPTER") != "" && get("SHARED_EXECUTION_ADAPTER") != "demo") ||
		get("SHARED_EXECUTION_BINDING") != "" || get("SHARED_CONFIRM_SYNTHETIC_PROBE") != "" ||
		get(desktopCertEnv) == "" || get(desktopKeyEnv) == "" || get(desktopCertEnv) == get(desktopKeyEnv) {
		return nil, desktopQualificationInvalid
	}
	for _, n := range []string{managementCertEnv, managementKeyEnv, managementRootEnv} {
		if get(n) == "" || get(desktopCertEnv) == get(n) || get(desktopKeyEnv) == get(n) {
			return nil, desktopQualificationInvalid
		}
	}
	host, e := desktopFixtureHost(get("PUBLIC_ORIGIN"))
	if e != nil {
		return nil, e
	}
	cert, e := readManagementFile(get(desktopCertEnv), false)
	if e != nil {
		return nil, desktopQualificationInvalid
	}
	key, e := readManagementFile(get(desktopKeyEnv), true)
	if e != nil {
		return nil, desktopQualificationInvalid
	}
	defer clear(key)
	pair, e := tls.X509KeyPair(cert, key)
	if e != nil || len(pair.Certificate) == 0 || len(pair.Certificate) > 4 {
		return nil, desktopQualificationInvalid
	}
	leaf, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil || leaf.IsCA || !leaf.BasicConstraintsValid || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || leaf.VerifyHostname(host) != nil || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return nil, desktopQualificationInvalid
	}
	serverAuth := false
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth {
			serverAuth = true
		}
	}
	if !serverAuth {
		return nil, desktopQualificationInvalid
	}
	// Server TLS, trusted private management client and private root are
	// distinct identities, not merely different filenames. Only read their
	// public certificate material; never load another private key here.
	for _, n := range []string{managementCertEnv, managementRootEnv} {
		pem, e := readManagementFile(get(n), false)
		if e != nil || !distinctDesktopCertificate(pair.Certificate, pem) {
			return nil, desktopQualificationInvalid
		}
	}
	return &desktopQualification{tls: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}}, nil
}

// All public certificate entries must be valid and distinct from the direct
// fixture server's key. configuredOwnerManagement verifies its own chain.
func distinctDesktopCertificate(chain [][]byte, raw []byte) bool {
	certificates := make([]*x509.Certificate, 0, len(chain))
	for _, der := range chain {
		c, e := x509.ParseCertificate(der)
		if e != nil {
			return false
		}
		certificates = append(certificates, c)
	}
	count := 0
	for rest := bytes.TrimSpace(raw); len(rest) > 0; {
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || count >= 16 {
			return false
		}
		c, e := x509.ParseCertificate(block.Bytes)
		if e != nil {
			return false
		}
		for _, desktop := range certificates {
			if bytes.Equal(c.RawSubjectPublicKeyInfo, desktop.RawSubjectPublicKeyInfo) || c.IsCA && desktop.CheckSignatureFrom(c) == nil {
				return false
			}
		}
		count++
		rest = bytes.TrimSpace(next)
	}
	return count > 0
}

// This fixture listener intentionally performs TLS itself. No forwarded
// header is accepted as evidence. Ordinary HTTP serving is unchanged.
func serveDesktopQualification(ctx context.Context, addr string, handler http.Handler, config *desktopQualification) error {
	if config == nil || config.tls == nil {
		return desktopQualificationInvalid
	}
	server := &http.Server{Addr: addr, Handler: handler, TLSConfig: config.tls.Clone(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, BaseContext: func(net.Listener) context.Context { return ctx }}
	stopped := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()
			done <- server.Shutdown(shutdown)
		case <-stopped:
			done <- nil
		}
	}()
	e := server.ListenAndServeTLS("", "")
	close(stopped)
	shutdownErr := <-done
	if errors.Is(e, http.ErrServerClosed) {
		return shutdownErr
	}
	return e
}
