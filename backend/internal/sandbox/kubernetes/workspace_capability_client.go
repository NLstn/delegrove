package kubernetes

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	storageclient "k8s.io/client-go/kubernetes/typed/storage/v1"
	"k8s.io/client-go/rest"
)

// WorkspaceCapabilityClient is a short-lived, trusted coordinator API
// client. It cannot inherit kubeconfig, service account, impersonation,
// client-certificate, exec plugin, proxy or refresh credentials. It is not
// passed into a runner. The caller must still check the fenced journal and
// current installation at each operation and revoke the remote grant.
type WorkspaceCapabilityClient struct {
	plan      WorkspaceCapabilityPlan
	core      coreclient.CoreV1Interface
	storage   storageclient.StorageV1Interface
	transport *workspaceCapabilityTransport
}

type workspaceCapabilityTransport struct {
	mu     sync.Mutex
	base   *http.Transport
	origin string
	bearer string
	expiry time.Time
}

func (c *WorkspaceCapabilityClient) String() string      { return "[scoped workspace API client]" }
func (c *WorkspaceCapabilityClient) GoString() string    { return c.String() }
func (t *workspaceCapabilityTransport) String() string   { return "[redacted capability transport]" }
func (t *workspaceCapabilityTransport) GoString() string { return t.String() }

func (t *workspaceCapabilityTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.bearer == "" || !time.Now().Before(t.expiry) || r.URL == nil || r.URL.Scheme != "https" ||
		r.URL.Host != t.origin || r.URL.User != nil || r.Host != "" && r.Host != t.origin {
		return nil, ErrUncertain
	}
	for name := range r.Header {
		if strings.EqualFold(name, "authorization") || strings.EqualFold(name, "proxy-authorization") || strings.HasPrefix(strings.ToLower(name), "impersonate-") {
			return nil, ErrUncertain
		}
	}
	// The narrow typed clients use a single explicit in-memory bearer.
	// Holding the lock through RoundTrip prevents concurrent Close from
	// permitting a new authenticated request after it returns.
	req := r.Clone(r.Context())
	req.Header.Set("Authorization", "Bearer "+t.bearer)
	return t.base.RoundTrip(req)
}

func (t *workspaceCapabilityTransport) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.bearer = ""
	t.base.CloseIdleConnections()
}

// NewWorkspaceCapabilityClient accepts only an independently configured TLS
// origin and CA bundle, plus the token actually issued for this exact plan.
// It intentionally has no rest.Config or kubeconfig input.
func NewWorkspaceCapabilityClient(origin string, caPEM []byte, p WorkspaceCapabilityPlan, token WorkspaceCapabilityToken) (*WorkspaceCapabilityClient, error) {
	return newWorkspaceCapabilityClient(origin, caPEM, p, token, nil)
}

// NewWorkspaceCapabilityClientWithBudget shares an explicit process-local
// API throttle across separately authenticated scoped clients. No other
// transport or authentication settings can be supplied.
func NewWorkspaceCapabilityClientWithBudget(origin string, caPEM []byte, p WorkspaceCapabilityPlan, token WorkspaceCapabilityToken, budget *WorkspaceAPIBudget) (*WorkspaceCapabilityClient, error) {
	if budget == nil {
		return nil, ErrUncertain
	}
	return newWorkspaceCapabilityClient(origin, caPEM, p, token, budget)
}
func newWorkspaceCapabilityClient(origin string, caPEM []byte, p WorkspaceCapabilityPlan, token WorkspaceCapabilityToken, budget *WorkspaceAPIBudget) (*WorkspaceCapabilityClient, error) {
	d, e := p.Digest()
	if e != nil || token.planDigest != d || !validCapabilityBearer(token.bearer) || !token.ExpiresAt.After(time.Now()) ||
		token.ExpiresAt.After(time.Now().Add(11*time.Minute)) {
		return nil, ErrUncertain
	}
	u, roots, e := workspaceCapabilityEndpoint(origin, caPEM)
	if e != nil {
		return nil, e
	}
	base := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}, TLSHandshakeTimeout: 5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second, DisableCompression: true, IdleConnTimeout: 15 * time.Second}
	transport := &workspaceCapabilityTransport{base: base, origin: u.Host, bearer: token.bearer, expiry: token.ExpiresAt}
	httpClient := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	cfg := &rest.Config{Host: origin}
	if budget != nil {
		cfg, e = budget.Apply(cfg)
		if e != nil {
			transport.close()
			return nil, ErrUncertain
		}
	}
	core, e := coreclient.NewForConfigAndClient(cfg, httpClient)
	if e != nil {
		transport.close()
		return nil, ErrUncertain
	}
	storage, e := storageclient.NewForConfigAndClient(cfg, httpClient)
	if e != nil {
		transport.close()
		return nil, ErrUncertain
	}
	return &WorkspaceCapabilityClient{plan: p, core: core, storage: storage, transport: transport}, nil
}

func validCapabilityBearer(b string) bool {
	if len(b) == 0 || len(b) > 16384 {
		return false
	}
	for _, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// Phase returns only the named namespace Pod and immutable Secret
// interfaces for the exact transfer or agent actor. The storage reader is
// separately provisioned; phase identities have no PV-wide read privilege.
func (c *WorkspaceCapabilityClient) Phase(p WorkspaceCapabilityPlan) (PodAPI, PhaseSecretAPI, error) {
	if c == nil || c.plan != p || (p.Actor != WorkspaceTransferActor && p.Actor != WorkspaceAgentActor) {
		return nil, nil, ErrUncertain
	}
	return c.core.Pods(p.Workspace.Namespace), c.core.Secrets(p.Workspace.Namespace), nil
}

// Reclaimer is limited to the exact bound storage reader and reclaim
// operations. The underlying server enforces the named grant; the
// existing WorkspaceReclaimAPI independently verifies UID and stop proof.
func (c *WorkspaceCapabilityClient) Reclaimer(p WorkspaceCapabilityPlan) (WorkspaceReclaimAPI, error) {
	if c == nil || c.plan != p || p.Actor != WorkspaceReclaimActor || p.Mode != WorkspaceCleanupCapability {
		return WorkspaceReclaimAPI{}, ErrUncertain
	}
	claims := c.core.PersistentVolumeClaims(p.Workspace.Namespace)
	return WorkspaceReclaimAPI{Reader: WorkspaceAPI{Namespaces: c.core.Namespaces(), Claims: claims, Volumes: c.core.PersistentVolumes(),
		Classes: c.storage.StorageClasses(), Drivers: c.storage.CSIDrivers()}, Claims: claims, Pods: c.core.Pods(p.Workspace.Namespace)}, nil
}

// Close drops local token access and idle connections. It is not remote
// revocation evidence; the journal still needs exact RBAC revocation.
func (c *WorkspaceCapabilityClient) Close() {
	if c != nil && c.transport != nil {
		c.transport.close()
	}
}

// AcceptWorkspaceCapabilityHandoff reconstructs the transient token only
// after a trusted controller client has authenticated its private mTLS
// response and independently verified the exact plan/digest. It is not a
// credential verifier: Kubernetes authenticates the bearer itself.
func AcceptWorkspaceCapabilityHandoff(p WorkspaceCapabilityPlan, digest, bearer string, expiry time.Time) (WorkspaceCapabilityToken, error) {
	d, e := p.Digest()
	if e != nil || d != digest || !validCapabilityBearer(bearer) || !expiry.After(time.Now()) || expiry.After(time.Now().Add(11*time.Minute)) {
		return WorkspaceCapabilityToken{}, ErrUncertain
	}
	return WorkspaceCapabilityToken{bearer: bearer, planDigest: d, ExpiresAt: expiry}, nil
}

// ValidateWorkspaceCapabilityEndpoint rejects malformed or ambient API
// trust before a worker can request its first one-shot capability.
func ValidateWorkspaceCapabilityEndpoint(origin string, caPEM []byte) error {
	_, _, e := workspaceCapabilityEndpoint(origin, caPEM)
	return e
}
func workspaceCapabilityEndpoint(origin string, caPEM []byte) (*url.URL, *x509.CertPool, error) {
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" ||
		u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.String() != origin || len(caPEM) == 0 || len(caPEM) > 64<<10 {
		return nil, nil, ErrUncertain
	}
	roots := x509.NewCertPool()
	// Require explicit CA certificates only, with no system-root fallback.
	restPEM := bytes.TrimSpace(caPEM)
	if len(restPEM) == 0 {
		return nil, nil, ErrUncertain
	}
	for len(restPEM) != 0 {
		if !bytes.HasPrefix(restPEM, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, nil, ErrUncertain
		}
		block, remaining := pem.Decode(restPEM)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, nil, ErrUncertain
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, nil, ErrUncertain
		}
		roots.AddCert(cert)
		restPEM = bytes.TrimSpace(remaining)
	}
	return u, roots, nil
}
