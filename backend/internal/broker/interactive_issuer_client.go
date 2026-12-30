package broker

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
)

// InteractiveIssuerClient is only held by the trusted disposable worker.
// It has no ordinary workload issuance or renewal methods. The signing
// root and runtime capability root never leave private control.
type InteractiveIssuerClient struct {
	transport  *ControllerClient
	controller WorkspaceControllerIdentity
	issuer     *x509.Certificate
	brokerCA   []byte
}

type InteractiveIssuedCredential struct {
	Material    kube.WorkspaceInteractiveCredentials `json:"-"`
	Fingerprint string
	Generation  uuid.UUID
	ExpiresAt   time.Time
}

func (InteractiveIssuedCredential) String() string { return "[private interactive issued credential]" }
func (InteractiveIssuedCredential) GoString() string {
	return "[private interactive issued credential]"
}

// brokerCA is the exact trust bundle that will be projected to the
// runtime. The controller's outbound TLS trust is fixed independently
// at construction. The returned leaf must chain directly to issuer.
func NewInteractiveIssuerClient(origin string, serverRoots *x509.CertPool, identity tls.Certificate, controllerCA, issuer *x509.Certificate, brokerCA []byte) (*InteractiveIssuerClient, error) {
	c, e := VerifyWorkspaceControllerIdentity(identity, controllerCA)
	if e != nil || issuer == nil || len(issuer.Raw) == 0 || len(brokerCA) == 0 || len(brokerCA) > 64<<10 {
		return nil, ErrInvalid
	}
	pin, e := x509.ParseCertificate(bytes.Clone(issuer.Raw))
	if e != nil || !pin.BasicConstraintsValid || !pin.IsCA || pin.KeyUsage&x509.KeyUsageCertSign == 0 || bytes.Equal(pin.RawSubjectPublicKeyInfo, controllerCA.RawSubjectPublicKeyInfo) {
		return nil, ErrInvalid
	}
	runtimeRoots := x509.NewCertPool()
	if !runtimeRoots.AppendCertsFromPEM(brokerCA) {
		return nil, ErrInvalid
	}
	roots := x509.NewCertPool()
	roots.AddCert(pin)
	transport, e := NewControllerClient(origin, serverRoots, roots, identity)
	if e != nil {
		return nil, e
	}
	return &InteractiveIssuerClient{transport: transport, controller: c, issuer: pin, brokerCA: bytes.Clone(brokerCA)}, nil
}
func (c *InteractiveIssuerClient) Close() {
	if c != nil && c.transport != nil {
		c.transport.Close()
	}
}

// Provision is deliberately once-only at the durable issuer. Any lost,
// malformed or denied response is ambiguous until guarded cleanup. Never
// renew or fall back to ordinary credentials. The caller must commit its
// separate issuance intent and validate the positive durable receipt before
// projecting this exact material.
func (c *InteractiveIssuerClient) Provision(ctx context.Context, ref ExecutionRef, policy kube.WorkspaceInteractivePolicy, input []byte, deadline time.Time) (InteractiveIssuedCredential, error) {
	return c.provision(ctx, ref, policy, input, deadline, privateInteractiveIssuePath)
}

// ProvisionRestored selects only the fixed reserved restored issuer route
// and verifies the exact canonical resume binding before any request.
func (c *InteractiveIssuerClient) ProvisionRestored(ctx context.Context, ref ExecutionRef, policy kube.WorkspaceInteractivePolicy, input []byte, deadline time.Time) (InteractiveIssuedCredential, error) {
	in, e := env.DecodeWorkspaceResumeInput(input, policy.InputDigest)
	if e != nil || in.Binding.ExecutionID != ref.ExecutionID || in.Binding.SessionID != ref.SessionID || in.Binding.Fence != ref.Fence {
		return InteractiveIssuedCredential{}, ErrDenied
	}
	if _, e = kube.NewWorkspaceRestoredInteractivePolicy(policy, input); e != nil {
		return InteractiveIssuedCredential{}, ErrDenied
	}
	return c.provision(ctx, ref, policy, input, deadline, privateRestoredInteractiveIssuePath)
}

func (c *InteractiveIssuerClient) provision(ctx context.Context, ref ExecutionRef, policy kube.WorkspaceInteractivePolicy, input []byte, deadline time.Time, path string) (InteractiveIssuedCredential, error) {
	var zero InteractiveIssuedCredential
	if c == nil || c.transport == nil || c.issuer == nil || policy.Validate() != nil || ref.ExecutionID == uuid.Nil || ref.SessionID == uuid.Nil || ref.Fence < 1 || ref.HolderID != c.controller.HolderID || ref.Binding != c.controller.Binding || policy.Installation != ref.Binding || len(input) == 0 || len(input) > 1<<20 || !time.Now().Before(deadline) || !time.Now().Before(c.controller.ExpiresAt) {
		return zero, ErrDenied
	}
	pod, e := uuid.Parse(ref.PodUID)
	if e != nil || pod == uuid.Nil || pod.String() != ref.PodUID {
		return zero, ErrDenied
	}
	issuerDigest := sha256.Sum256(c.issuer.Raw)
	inputDigest := sha256.Sum256(input)
	if hex.EncodeToString(issuerDigest[:]) != policy.InteractiveIssuerDigest || hex.EncodeToString(inputDigest[:]) != policy.InputDigest {
		return zero, ErrDenied
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return zero, ErrUnavailable
	}
	csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if e != nil {
		return zero, ErrUnavailable
	}
	body, e := json.Marshal(interactiveIssueRequest{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, Fence: ref.Fence, PodID: pod, CSR: csr})
	if e != nil {
		return zero, ErrUnavailable
	}
	defer clear(body)
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, c.transport.origin+path, bytes.NewReader(body))
	if e != nil {
		return zero, ErrInvalid
	}
	req.Header.Set("Content-Type", "application/json")
	res, e := c.transport.http.Do(req)
	if e != nil {
		return zero, ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode == 401 || res.StatusCode == 403 {
		return zero, ErrDenied
	}
	if res.StatusCode != 200 || len(res.Header.Values("Content-Type")) != 1 || res.Header.Get("Content-Type") != "application/json" || len(res.Header.Values("Content-Encoding")) != 0 {
		return zero, ErrUnavailable
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, 16385))
	if e != nil || len(raw) > 16384 {
		clear(raw)
		return zero, ErrUnavailable
	}
	defer clear(raw)
	var issued interactiveIssueResponse
	if wire.DecodeCanonical(bytes.NewReader(raw), &issued) != nil {
		return zero, ErrUnavailable
	}
	defer clear(issued.Certificate)
	defer clear(issued.Issuer)
	now := time.Now()
	leaf, e := x509.ParseCertificate(issued.Certificate)
	if e != nil || issued.Generation == uuid.Nil || !bytes.Equal(issued.Issuer, c.issuer.Raw) || leaf.IsCA || !leaf.BasicConstraintsValid || len(leaf.Subject.Names) != 0 || leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(leaf.UnknownExtKeyUsage) != 0 || len(leaf.URIs) != 1 || len(leaf.DNSNames) != 0 || len(leaf.IPAddresses) != 0 || len(leaf.EmailAddresses) != 0 || !key.PublicKey.Equal(leaf.PublicKey) || leaf.CheckSignatureFrom(c.issuer) != nil {
		return zero, ErrDenied
	}
	expected := "spiffe://delegrove/installation/" + strings.TrimPrefix(ref.Binding, "sha256:") + "/pod/" + pod.String() + "/execution/" + ref.ExecutionID.String() + "/interactive/v1"
	if leaf.URIs[0].String() != expected || issued.ExpiresMillis != leaf.NotAfter.UnixMilli() || !now.Before(leaf.NotAfter) || leaf.NotAfter.After(minTime(deadline, minTime(c.controller.ExpiresAt, c.issuer.NotAfter))) || leaf.NotAfter.After(now.Add(runtimegrant.MaxLife)) || ctx.Err() != nil {
		return zero, ErrDenied
	}
	roots := x509.NewCertPool()
	roots.AddCert(c.issuer)
	chains, e := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if e != nil || len(chains) != 1 || len(chains[0]) != 2 || !bytes.Equal(chains[0][1].Raw, c.issuer.Raw) {
		return zero, ErrDenied
	}
	if issued.LocalCapability == issued.NativePassword || issued.LocalCapability == issued.Bearer || issued.NativePassword == issued.Bearer {
		return zero, ErrDenied
	}
	for _, token := range []string{issued.LocalCapability, issued.NativePassword, issued.Bearer} {
		if !validIssuedInteractiveCapability(token) {
			return zero, ErrDenied
		}
	}
	keyDER, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return zero, ErrUnavailable
	}
	defer clear(keyDER)
	fp := sha256.Sum256(leaf.Raw)
	return InteractiveIssuedCredential{
		Fingerprint: hex.EncodeToString(fp[:]), Generation: issued.Generation, ExpiresAt: leaf.NotAfter.UTC(),
		Material: kube.WorkspaceInteractiveCredentials{BrokerCA: bytes.Clone(c.brokerCA), Certificate: append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issued.Certificate}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issued.Issuer})...), PrivateKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), Bearer: issued.Bearer, LocalCapability: issued.LocalCapability, NativePassword: issued.NativePassword, Input: bytes.Clone(input)},
	}, nil
}

// The issuer response needs format validation only. These independent
// 256-bit capability values are not looked up in the ordinary grant table;
// do not hash the native local password as a side effect of validating it.
func validIssuedInteractiveCapability(value string) bool {
	if len(value) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	defer clear(raw)
	return err == nil && len(raw) == 32
}
