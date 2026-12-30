package broker

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

func controllerCredential(t *testing.T, ca workloadCA, binding string, holder uuid.UUID) tls.Certificate {
	t.Helper()
	return controllerCredentialWithLifetime(t, ca, binding, holder, 20*time.Minute)
}
func controllerCredentialWithLifetime(t *testing.T, ca workloadCA, binding string, holder uuid.UUID, lifetime time.Duration) tls.Certificate {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	u, e := url.Parse("spiffe://delegrove/controller/" + strings.TrimPrefix(binding, "sha256:") + "/" + holder.String())
	if e != nil {
		t.Fatal(e)
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if e != nil {
		t.Fatal(e)
	}
	tmpl := &x509.Certificate{SerialNumber: serial, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(lifetime), URIs: []*url.URL{u}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key}
}
func provisionFixtureClient(t *testing.T, s *httptest.Server, cert tls.Certificate) *http.Client {
	t.Helper()
	return inferenceClient(t, s, cert)
}
func sendProvision(t *testing.T, c *http.Client, s, path string, request ProvisionRequest, want int) ProvisionResponse {
	t.Helper()
	data, e := json.Marshal(request)
	if e != nil {
		t.Fatal(e)
	}
	req, e := http.NewRequestWithContext(t.Context(), "POST", s+path, bytes.NewReader(data))
	if e != nil {
		t.Fatal(e)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Controller-Identity", "never-use-headers")
	r, e := c.Do(req)
	body := readProxy(t, r, e, want)
	var res ProvisionResponse
	if want == 200 {
		if json.Unmarshal([]byte(body), &res) != nil || res.Ticket == "" {
			t.Fatal("missing provisioning result")
		}
		if r.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("credential response may be cached")
		}
	} else if strings.Contains(body, `"ticket"`) {
		t.Fatal("denial returned a credential")
	}
	return res
}

func TestControllerProvisioningAndRenewal(t *testing.T) {
	x := makeInferenceFixture(t)
	f := x.f
	ref := f.executionAdapter(t, f.alice, model.KubernetesOpenCodeAdapter)
	probe := f.execution(t, f.alice)
	second := f.executionAdapter(t, f.bob, model.KubernetesOpenCodeAdapter)
	workloadCA := makeWorkloadCA(t)
	controllerCA := makeWorkloadCA(t)
	p, e := NewProvisioner(x.broker, workloadCA.cert, workloadCA.key, "litellm-personal")
	if e != nil {
		t.Fatal(e)
	}
	controller := httptest.NewUnstartedServer(p.Handler())
	controller.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: controllerCA.pool}
	controller.StartTLS()
	t.Cleanup(controller.Close)
	c := provisionFixtureClient(t, controller, controllerCredential(t, controllerCA, ref.Binding, ref.HolderID))
	wrong := provisionFixtureClient(t, controller, controllerCredential(t, controllerCA, ref.Binding, uuid.New()))
	probeClient := provisionFixtureClient(t, controller, controllerCredential(t, controllerCA, probe.Binding, probe.HolderID))
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if e != nil {
		t.Fatal(e)
	}
	request := func(r ExecutionRef) ProvisionRequest {
		return ProvisionRequest{ExecutionID: r.ExecutionID, SessionID: r.SessionID, Fence: r.Fence, PodUID: r.PodUID, CSR: csr}
	}
	const path = "/internal/workloads/provision"
	// The same valid controller identity and CSR that can provision the
	// OpenCode adapter must not be accepted by the workspace-only route.
	workspaceOnly := httptest.NewUnstartedServer(p.workspaceHandler())
	workspaceOnly.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: controllerCA.pool}
	workspaceOnly.StartTLS()
	t.Cleanup(workspaceOnly.Close)
	workspaceClient := provisionFixtureClient(t, workspaceOnly, controllerCredential(t, controllerCA, ref.Binding, ref.HolderID))
	sendProvision(t, workspaceClient, workspaceOnly.URL, path, request(ref), 403)
	sendProvision(t, workspaceClient, workspaceOnly.URL, "/internal/workloads/renew", ProvisionRequest{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, Fence: ref.Fence, PodUID: ref.PodUID}, 404)
	// Even if an operator configured the wrong client CA, a controller leaf
	// signed by the workload issuer may never provision workload credentials.
	misconfigured := httptest.NewUnstartedServer(p.Handler())
	misconfigured.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: workloadCA.pool}
	misconfigured.StartTLS()
	t.Cleanup(misconfigured.Close)
	sharedCAClient := provisionFixtureClient(t, misconfigured, controllerCredential(t, workloadCA, ref.Binding, ref.HolderID))
	sendProvision(t, sharedCAClient, misconfigured.URL, path, request(ref), 401)
	sendProvision(t, wrong, controller.URL, path, request(ref), 403)
	sendProvision(t, c, controller.URL, path, request(second), 403)
	sendProvision(t, probeClient, controller.URL, path, request(probe), 403)
	bad := request(ref)
	bad.PodUID = uuid.NewString()
	sendProvision(t, c, controller.URL, path, bad, 403)
	bad = request(ref)
	bad.Fence++
	sendProvision(t, c, controller.URL, path, bad, 403)
	unsafe, _ := url.Parse("spiffe://delegrove/installation/" + strings.TrimPrefix(ref.Binding, "sha256:") + "/pod/" + second.PodUID + "/execution/" + second.ExecutionID.String())
	bad = request(ref)
	bad.CSR, e = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{URIs: []*url.URL{unsafe}}, key)
	if e != nil {
		t.Fatal(e)
	}
	sendProvision(t, c, controller.URL, path, bad, 400)
	var count int64
	if e = f.db.Model(&model.InferenceTicket{}).Count(&count).Error; e != nil || count != 0 {
		t.Fatal("denied provisioning created a ticket", e, count)
	}
	res := sendProvision(t, c, controller.URL, path, request(ref), 200)
	leaf, e := x509.ParseCertificate(res.Certificate)
	if e != nil || !leaf.PublicKey.(*ecdsa.PublicKey).Equal(&key.PublicKey) || !bytes.Equal(res.Issuer, workloadCA.cert.Raw) {
		t.Fatal("incorrect certificate or key", e)
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() == unsafe.String() || !strings.HasSuffix(leaf.URIs[0].String(), "/pod/"+ref.PodUID+"/execution/"+ref.ExecutionID.String()) || leaf.IsCA {
		t.Fatal("incorrect issued identity")
	}
	var lease model.WorkerLease
	if e = f.db.Take(&lease, "execution_id = ?", ref.ExecutionID).Error; e != nil || leaf.NotAfter.After(lease.Deadline) {
		t.Fatal("certificate outlives lease deadline", e)
	}
	cert := tls.Certificate{Certificate: [][]byte{res.Certificate, res.Issuer}, PrivateKey: key}
	inference := inferenceServer(t, x.broker, workloadCA)
	agent := inferenceClient(t, inference, cert)
	r, e := proxyRequest(t, agent, inference.URL, res.Ticket, "GET", "/v1/models", "")
	readProxy(t, r, e, 200)
	// The workload certificate cannot authenticate to the distinct controller CA.
	workloadClient := provisionFixtureClient(t, controller, cert)
	r, e = workloadClient.Post(controller.URL+path, "application/json", strings.NewReader("{}"))
	if e == nil {
		if r != nil {
			r.Body.Close()
		}
		t.Fatal("workload certificate accepted by controller TLS")
	}
	renew := request(ref)
	renew.CSR = nil
	rotated := sendProvision(t, c, controller.URL, "/internal/workloads/renew", renew, 200)
	if rotated.Ticket == res.Ticket || len(rotated.Certificate) != 0 || len(rotated.Issuer) != 0 {
		t.Fatal("invalid renewal")
	}
	r, e = proxyRequest(t, agent, inference.URL, rotated.Ticket, "GET", "/v1/models", "")
	readProxy(t, r, e, 200)
	var tickets []model.InferenceTicket
	if e = f.db.Find(&tickets).Error; e != nil || len(tickets) != 2 {
		t.Fatal("unexpected ticket inventory", e)
	}
	for _, ticket := range tickets {
		if ticket.Digest == res.Ticket || ticket.Digest == rotated.Ticket || ticket.ExecutionID != ref.ExecutionID || ticket.HolderID != ref.HolderID || ticket.ExpiresAt.After(lease.Deadline) {
			t.Fatal("incorrect stored ticket")
		}
	}
	controllerRoots := x509.NewCertPool()
	controllerRoots.AddCert(controller.Certificate())
	trusted, e := NewControllerClient(controller.URL, controllerRoots, workloadCA.pool, controllerCredential(t, controllerCA, ref.Binding, ref.HolderID))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(trusted.Close)
	issued, e := trusted.Provision(t.Context(), ref)
	if e != nil {
		t.Fatal(e)
	}
	credential, e := tls.X509KeyPair(issued.CertificatePEM, issued.PrivateKeyPEM)
	if e != nil {
		t.Fatal(e)
	}
	client := inferenceClient(t, inference, credential)
	newTicket, e := trusted.Renew(t.Context(), ref)
	if e != nil {
		t.Fatal(e)
	}
	r, e = proxyRequest(t, client, inference.URL, newTicket, "GET", "/v1/models", "")
	readProxy(t, r, e, 200)
	if e = f.db.Model(&model.Session{}).Where("id = ?", ref.SessionID).Update("status", model.Cancelled).Error; e != nil {
		t.Fatal(e)
	}
	sendProvision(t, c, controller.URL, "/internal/workloads/renew", renew, 403)
	r, e = proxyRequest(t, agent, inference.URL, rotated.Ticket, "GET", "/v1/models", "")
	readProxy(t, r, e, 403)
}
