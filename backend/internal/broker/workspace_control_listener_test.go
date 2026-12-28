package broker

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"k8s.io/apimachinery/pkg/types"
)

func workspaceControlTestIdentity(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	ca := makeWorkloadCA(t)
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	combinedMust(t, e)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(912), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, leaf, ca.cert, &key.PublicKey, ca.key)
	combinedMust(t, e)
	return tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key}, ca.pool
}

func TestWorkspaceControlExactPrivateRoutes(t *testing.T) {
	issuer, other := makeWorkloadCA(t), makeWorkloadCA(t)
	binding := "sha256:" + strings.Repeat("a", 64)
	holder := uuid.New()
	marker := func(name string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Fixture-Route", name)
			w.WriteHeader(http.StatusNoContent)
		})
	}
	h, e := workspaceControlRoutes(binding, issuer.cert, marker("phase"), marker("input"), marker("result"), marker("capability"), marker("provision"))
	combinedMust(t, e)
	server := httptest.NewUnstartedServer(h)
	clientCAs := issuer.pool.Clone()
	clientCAs.AddCert(other.cert)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client := func(c workloadCA, b string) *ControllerClient {
		x, e := NewControllerClient(server.URL, roots, issuer.pool, controllerCredential(t, c, b, holder))
		combinedMust(t, e)
		t.Cleanup(x.Close)
		return x
	}
	good := client(issuer, binding)
	wrongBinding := client(issuer, "sha256:"+strings.Repeat("b", 64))
	wrongIssuer := client(other, binding)
	request := func(c *ControllerClient, method, path, authorization string, want int, route string) {
		t.Helper()
		req, e := http.NewRequestWithContext(t.Context(), method, server.URL+path, bytes.NewBufferString("{}"))
		combinedMust(t, e)
		req.Header.Set("Content-Type", "application/json")
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		res, e := c.http.Do(req)
		combinedMust(t, e)
		res.Body.Close()
		if res.StatusCode != want || res.Header.Get("X-Fixture-Route") != route || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("route %s status=%d marker=%q", path, res.StatusCode, res.Header.Get("X-Fixture-Route"))
		}
	}
	for path, name := range map[string]string{
		workspacePhaseIssuePath: "phase", workspaceAgentInputPath: "input", workspaceObserveResultPath: "result", workspaceFinishResultPath: "result",
		workspaceAcquireCapabilityPath: "capability", workspaceRetireCapabilityPath: "capability", workspaceActiveCapabilityPath: "capability", "/internal/workloads/provision": "provision",
	} {
		request(good, "POST", path, "", 204, name)
		request(wrongBinding, "POST", path, "", 401, "")
		request(wrongIssuer, "POST", path, "", 401, "")
		request(good, "GET", path, "", 404, "")
		request(good, "POST", path+"?x=1", "", 400, "")
		request(good, "POST", path, "Bearer forbidden", 400, "")
	}
	for _, path := range []string{"/", "/odata/Sessions", "/artifacts/fixture/patch", "/internal/workloads/renew", "/internal/workspaces/", "/internal/workspaces/extra", "/v1/chat/completions", "/mcp"} {
		request(good, "POST", path, "", 404, "")
	}
	request(good, "POST", "/internal/workspaces/%61gent-input", "", 400, "")
}

// Exercise the actual production-shaped listener constructor with the
// disposable PostgreSQL broker services and real loopback TLS. The
// empty management provider is never contacted by this routing test.
func TestPrivateWorkspaceControlServerConfiguration(t *testing.T) {
	if os.Getenv("DELEGROVE_TEST_POSTGRES") == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	x := makeInferenceFixture(t)
	x.f.b = x.broker
	f := makeGitHubBrokerFixtureOn(t, x.f)
	b := f.f.b
	controllerCA, phaseCA, workloadCA := makeWorkloadCA(t), makeWorkloadCA(t), makeWorkloadCA(t)
	authority, e := workspace.NewPhaseAuthority(phaseCA.cert, phaseCA.key)
	combinedMust(t, e)
	j := workspace.New(f.f.db)
	binding := "sha256:" + strings.Repeat("a", 64)
	capability, e := workspace.NewCapabilityController(workspace.CapabilityManager{Journal: j, Provider: kube.WorkspaceCapabilityProvider{}, Audience: "fixture-api"}, binding, "delegrove-workspace-control-fixture", types.UID(uuid.NewString()), func(context.Context) error { return nil })
	combinedMust(t, e)
	p, e := NewProvisioner(b, workloadCA.cert, workloadCA.key, "litellm-personal")
	combinedMust(t, e)
	key := make([]byte, 32)
	_, e = rand.Read(key)
	combinedMust(t, e)
	defer clear(key)
	result, e := artifact.NewResultStore(f.f.db, artifact.ResultKeyring{Active: "fixture", Keys: map[string][]byte{"fixture": key}}, b.github, b.GitHubCredentials(), artifact.DefaultResultConfig())
	combinedMust(t, e)
	services := WorkspaceControlServices{Binding: binding, ControllerCA: controllerCA.cert, PhaseAuthority: authority, Journal: j, Broker: b, ResultStore: result, WorkloadProvisioner: p, Capabilities: capability}
	identity, roots := workspaceControlTestIdentity(t)
	bad := services
	bad.Binding = "sha256:" + strings.Repeat("b", 64)
	if _, e = NewWorkspaceControlServer("127.0.0.1:0", identity, bad); e == nil {
		t.Fatal("mismatched installation accepted")
	}
	bad = services
	bad.ControllerCA = workloadCA.cert
	if _, e = NewWorkspaceControlServer("127.0.0.1:0", identity, bad); e == nil {
		t.Fatal("workload CA reused as controller trust")
	}
	bad = services
	bad.ControllerCA = phaseCA.cert
	if _, e = NewWorkspaceControlServer("127.0.0.1:0", identity, bad); e == nil {
		t.Fatal("phase CA reused as controller trust")
	}
	srv, e := NewWorkspaceControlServer("127.0.0.1:0", identity, services)
	combinedMust(t, e)
	if srv.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert || srv.WriteTimeout <= workspaceCapabilityStepTimeout || srv.ReadHeaderTimeout <= 0 || srv.MaxHeaderBytes <= 0 {
		t.Fatal("private listener omitted required bounds")
	}
	listener, e := net.Listen("tcp", srv.Addr)
	combinedMust(t, e)
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(listener, "", "") }()
	defer func() {
		_ = srv.Close()
		if e := <-done; e != nil && !errors.Is(e, http.ErrServerClosed) {
			t.Error("private listener stopped unexpectedly")
		}
	}()
	client, e := NewControllerClient("https://"+listener.Addr().String(), roots, workloadCA.pool, controllerCredential(t, controllerCA, binding, uuid.New()))
	combinedMust(t, e)
	defer client.Close()
	for _, path := range []string{"/odata/Sessions", "/v1/chat/completions", "/internal/workloads/renew"} {
		req, e := http.NewRequestWithContext(t.Context(), http.MethodPost, client.origin+path, bytes.NewBufferString("{}"))
		combinedMust(t, e)
		res, e := client.http.Do(req)
		combinedMust(t, e)
		res.Body.Close()
		if res.StatusCode != 404 {
			t.Fatal("unexpected route exposed", path, res.StatusCode)
		}
	}
}
