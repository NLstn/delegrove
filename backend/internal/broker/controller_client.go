package broker

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ControllerClient is used by the trusted coordinator, never the agent. Its
// TLS identity is a controller identity; the per-workload key is generated
// locally and the signer receives only its CSR. It never trusts a returned
// certificate without validating the expected workload identity and CA.
type ControllerClient struct {
	origin        string
	http          *http.Client
	workloadRoots *x509.CertPool
}

type WorkloadCredentials struct {
	Ticket         string
	CertificatePEM []byte
	PrivateKeyPEM  []byte
	ExpiresAt      time.Time
}

func NewControllerClient(origin string, serverRoots, workloadRoots *x509.CertPool, identity tls.Certificate) (*ControllerClient, error) {
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || serverRoots == nil || workloadRoots == nil || len(identity.Certificate) == 0 || identity.PrivateKey == nil {
		return nil, ErrInvalid
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: serverRoots.Clone(), Certificates: []tls.Certificate{identity}}, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second, DisableCompression: true}
	return &ControllerClient{origin: origin, http: &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, workloadRoots: workloadRoots.Clone()}, nil
}
func (c *ControllerClient) Close() { c.http.CloseIdleConnections() }

func (c *ControllerClient) request(ctx context.Context, path string, ref ExecutionRef, csr []byte) (ProvisionResponse, error) {
	var out ProvisionResponse
	body, e := json.Marshal(ProvisionRequest{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, Fence: ref.Fence, PodUID: ref.PodUID, CSR: csr})
	if e != nil {
		return out, ErrInvalid
	}
	req, e := http.NewRequestWithContext(ctx, "POST", c.origin+path, bytes.NewReader(body))
	if e != nil {
		return out, ErrInvalid
	}
	req.Header.Set("Content-Type", "application/json")
	res, e := c.http.Do(req)
	if e != nil {
		return out, ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		return out, ErrDenied
	}
	if res.StatusCode != http.StatusOK {
		return out, ErrUnavailable
	}
	data, e := io.ReadAll(io.LimitReader(res.Body, 16385))
	if e != nil || len(data) > 16384 {
		return out, ErrUnavailable
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&out) != nil || dec.Decode(new(any)) != io.EOF {
		return ProvisionResponse{}, ErrUnavailable
	}
	if _, e = grantDigest(out.Ticket); e != nil {
		return ProvisionResponse{}, ErrUnavailable
	}
	return out, nil
}
func (c *ControllerClient) Provision(ctx context.Context, ref ExecutionRef) (WorkloadCredentials, error) {
	var out WorkloadCredentials
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return out, ErrUnavailable
	}
	csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if e != nil {
		return out, ErrUnavailable
	}
	result, e := c.request(ctx, "/internal/workloads/provision", ref, csr)
	if e != nil {
		return out, e
	}
	leaf, e := x509.ParseCertificate(result.Certificate)
	if e != nil {
		return out, ErrUnavailable
	}
	issuer, e := x509.ParseCertificate(result.Issuer)
	if e != nil {
		return out, ErrUnavailable
	}
	pool := x509.NewCertPool()
	pool.AddCert(issuer)
	if _, e = leaf.Verify(x509.VerifyOptions{Roots: c.workloadRoots, Intermediates: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); e != nil {
		return out, ErrDenied
	}
	expected := "spiffe://delegrove/installation/" + strings.TrimPrefix(ref.Binding, "sha256:") + "/pod/" + ref.PodUID + "/execution/" + ref.ExecutionID.String()
	if leaf.IsCA || len(leaf.URIs) != 1 || leaf.URIs[0].String() != expected || !key.PublicKey.Equal(leaf.PublicKey) || leaf.CheckSignatureFrom(issuer) != nil {
		return out, ErrDenied
	}
	raw, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return out, ErrUnavailable
	}
	out = WorkloadCredentials{Ticket: result.Ticket, CertificatePEM: append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: result.Certificate}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: result.Issuer})...), PrivateKeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), ExpiresAt: leaf.NotAfter.UTC()}
	return out, nil
}
func (c *ControllerClient) Renew(ctx context.Context, ref ExecutionRef) (string, error) {
	result, e := c.request(ctx, "/internal/workloads/renew", ref, nil)
	if e != nil {
		return "", e
	}
	if len(result.Certificate) != 0 || len(result.Issuer) != 0 {
		return "", ErrUnavailable
	}
	return result.Ticket, nil
}
