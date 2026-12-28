package kubernetes

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func testCapabilityCA(s *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
}

func TestWorkspaceCapabilityClientPinnedTransport(t *testing.T) {
	p := capabilityFixture(t)
	d, e := p.Digest()
	if e != nil {
		t.Fatal(e)
	}
	token := WorkspaceCapabilityToken{bearer: "synthetic-token", planDigest: d, ExpiresAt: time.Now().Add(time.Minute)}
	var calls, redirected atomic.Int32
	sink := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected.Add(1)
		w.WriteHeader(500)
	}))
	defer sink.Close()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+token.bearer || len(r.TLS.PeerCertificates) != 0 ||
			r.Header.Get("Impersonate-User") != "" || r.Header.Get("Cookie") != "" {
			t.Error("unexpected API authentication")
			w.WriteHeader(403)
			return
		}
		if r.URL.Path == "/api/v1/namespaces/"+p.Workspace.Namespace+"/secrets/redirect" {
			http.Redirect(w, r, sink.URL, http.StatusTemporaryRedirect)
			return
		}
		if r.Method != "GET" || r.URL.Path != "/api/v1/namespaces/"+p.Workspace.Namespace+"/pods/expected" {
			t.Error("unexpected API request")
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(core.Pod{TypeMeta: meta.TypeMeta{APIVersion: "v1", Kind: "Pod"}, ObjectMeta: meta.ObjectMeta{Name: "expected", Namespace: p.Workspace.Namespace}})
	}))
	defer s.Close()
	// A proxy environment setting must never redirect scoped credentials.
	t.Setenv("HTTPS_PROXY", sink.URL)
	t.Setenv("HTTP_PROXY", sink.URL)
	t.Setenv("NO_PROXY", "")
	ca := testCapabilityCA(s)
	client, e := NewWorkspaceCapabilityClient(s.URL, ca, p, token)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	pods, secrets, e := client.Phase(p)
	if e != nil {
		t.Fatal(e)
	}
	pod, e := pods.Get(context.Background(), "expected", meta.GetOptions{})
	if e != nil || pod.Name != "expected" || calls.Load() != 1 {
		t.Fatal("pinned client did not reach expected API", e)
	}
	if _, e = secrets.Get(context.Background(), "redirect", meta.GetOptions{}); e == nil || redirected.Load() != 0 {
		t.Fatal("redirect followed")
	}
	other := p
	other.Generation++
	if _, _, e = client.Phase(other); e == nil {
		t.Fatal("different plan accepted")
	}
	if _, e = client.Reclaimer(p); e == nil {
		t.Fatal("phase actor accepted as reclaimer")
	}
	if _, e = NewWorkspaceCapabilityClient(s.URL, ca, other, token); e == nil {
		t.Fatal("token reused for other generation")
	}
	for _, origin := range []string{"http://127.0.0.1:1234", s.URL + "/", s.URL + "?q=1", s.URL + "#fragment", "https://user@localhost"} {
		if _, e = NewWorkspaceCapabilityClient(origin, ca, p, token); e == nil {
			t.Fatal("invalid origin accepted")
		}
	}
	expired := token
	expired.ExpiresAt = time.Now().Add(-time.Second)
	if _, e = NewWorkspaceCapabilityClient(s.URL, ca, p, expired); e == nil {
		t.Fatal("expired capability accepted")
	}
	if _, e = NewWorkspaceCapabilityClient(s.URL, nil, p, token); e == nil {
		t.Fatal("ambient CA accepted")
	}
	if _, e = NewWorkspaceCapabilityClient(s.URL, append(append([]byte{}, ca...), []byte("not a certificate")...), p, token); e == nil {
		t.Fatal("malformed CA bundle accepted")
	}
	malformed := token
	malformed.bearer = "synthetic\r\nAuthorization: other"
	if _, e = NewWorkspaceCapabilityClient(s.URL, ca, p, malformed); e == nil {
		t.Fatal("malformed bearer accepted")
	}
	req, _ := http.NewRequest(http.MethodGet, s.URL+"/api", nil)
	req.Header.Set("Impersonate-User", "admin")
	if _, e = client.transport.RoundTrip(req); e == nil {
		t.Fatal("impersonation accepted")
	}
	req, _ = http.NewRequest(http.MethodGet, sink.URL+"/api", nil)
	if _, e = client.transport.RoundTrip(req); e == nil {
		t.Fatal("foreign origin accepted")
	}
	if strings.Contains(fmt.Sprintf("%+v %#v %+v", client, client.transport, token), token.bearer) {
		t.Fatal("bearer formatted")
	}
	// Expiration is checked at each request, not just construction.
	client.transport.mu.Lock()
	client.transport.expiry = time.Now().Add(-time.Second)
	client.transport.mu.Unlock()
	if _, e = pods.Get(context.Background(), "expected", meta.GetOptions{}); e == nil {
		t.Fatal("expired transport used")
	}
	client.transport.mu.Lock()
	client.transport.expiry = time.Now().Add(time.Minute)
	client.transport.mu.Unlock()
	n := calls.Load()
	client.Close()
	if _, e = pods.Get(context.Background(), "expected", meta.GetOptions{}); e == nil || calls.Load() != n || redirected.Load() != 0 {
		t.Fatal("closed transport sent request")
	}
}

func TestWorkspaceCapabilityClientRejectsUntrustedTLS(t *testing.T) {
	p := capabilityFixture(t)
	d, e := p.Digest()
	if e != nil {
		t.Fatal(e)
	}
	token := WorkspaceCapabilityToken{bearer: "synthetic-token", planDigest: d, ExpiresAt: time.Now().Add(time.Minute)}
	var calls atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(500)
	}))
	defer s.Close()
	// The httptest CA has IP SANs but no match for this arbitrary DNS name.
	// Use a deliberately mismatched origin without depending on external DNS:
	// the loopback alias localhost is matched by the fixture, so instead
	// use an independently generated CA pin.
	ca := newCapabilityTestCA(t)
	client, e := NewWorkspaceCapabilityClient(s.URL, ca, p, token)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	pods, _, e := client.Phase(p)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = pods.Get(context.Background(), "expected", meta.GetOptions{}); e == nil || calls.Load() != 0 {
		t.Fatal("untrusted TLS endpoint received credentials")
	}
}

func newCapabilityTestCA(t *testing.T) []byte {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(99), Subject: pkix.Name{CommonName: "independent test CA"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
