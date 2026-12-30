package artifact

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/publicationwire"
)

type publicationTestCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func makePublicationTestCA(t *testing.T, name string) publicationTestCA {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true}
	raw, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	parsed, e := x509.ParseCertificate(raw)
	if e != nil {
		t.Fatal(e)
	}
	return publicationTestCA{parsed, key}
}

type publicationTestPeer struct {
	client      *http.Client
	server      *httptest.Server
	signer      *publicationwire.Signer
	verifier    *publicationwire.Verifier
	ownerClient *PublicationOwnerClient
}

func makePublicationTestPeer(t *testing.T, store *PublicationStore, cas []publicationTestCA, idx int, binding string) publicationTestPeer {
	t.Helper()
	ca := cas[idx]
	role := store.role
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	u, e := url.Parse("spiffe://delegrove/installation/" + strings.TrimPrefix(binding, "sha256:") + "/publication/v1/" + string(role))
	if e != nil {
		t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), URIs: []*url.URL{u}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	raw, e := x509.CreateCertificate(rand.Reader, leaf, ca.cert, &key.PublicKey, ca.key)
	if e != nil {
		t.Fatal(e)
	}
	identity := tls.Certificate{Certificate: [][]byte{raw, ca.cert.Raw}, PrivateKey: key}
	signer, e := publicationwire.NewSigner(binding, role, identity)
	if e != nil {
		t.Fatal(e)
	}
	v, e := publicationwire.NewVerifier(binding, role, ca.cert, cas[1-idx].cert, cas[2].cert, cas[3].cert, cas[4].cert, cas[5].cert, cas[6].cert)
	if e != nil {
		t.Fatal(e)
	}
	h, e := NewPrivatePublicationOwnerHandler(store, v)
	if e != nil {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	server := httptest.NewUnstartedServer(h)
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	t.Cleanup(server.Close)
	tr := server.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = tr.TLSClientConfig.Clone()
	tr.TLSClientConfig.Certificates = []tls.Certificate{identity}
	t.Cleanup(tr.CloseIdleConnections)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	ownerClient, e := NewPublicationOwnerClient(server.URL, binding, role, roots, identity)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(ownerClient.Close)
	return publicationTestPeer{client: &http.Client{Transport: tr}, server: server, signer: signer, verifier: v, ownerClient: ownerClient}
}
func (p publicationTestPeer) call(t *testing.T, path string, signed []byte, want int) []byte {
	t.Helper()
	req, e := http.NewRequestWithContext(t.Context(), http.MethodPost, p.server.URL+path, bytes.NewReader(signed))
	if e != nil {
		t.Fatal(e)
	}
	req.Header.Set("Content-Type", "application/json")
	res, e := p.client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(res.Body, publicationwire.MaxBody+1))
	if e != nil || len(raw) > publicationwire.MaxBody || res.StatusCode != want || res.Header.Get("Cache-Control") != "private, no-store" {
		t.Fatalf("private %s got %d expected %d: %s (%v)", path, res.StatusCode, want, raw, e)
	}
	return raw
}
func qualifyPrivatePublicationOwnerHTTP(t *testing.T, p *publicationProviderFixture, stores []*PublicationStore, current model.BrowserSession) {
	t.Helper()
	cas := make([]publicationTestCA, 7)
	for i := range cas {
		cas[i] = makePublicationTestCA(t, fmt.Sprintf("disposable-publication-%d", i))
	}
	binding := "sha256:" + strings.Repeat("a", 64)
	a, b := makePublicationTestPeer(t, stores[0], cas, 0, binding), makePublicationTestPeer(t, stores[1], cas, 1, binding)
	if _, e := NewPrivatePublicationOwnerHandler(stores[0], b.verifier); e == nil {
		t.Fatal("approver accepted status listener verifier")
	}
	if _, e := NewPrivatePublicationOwnerHandler(stores[1], a.verifier); e == nil {
		t.Fatal("publisher accepted approval verifier")
	}
	login := model.ManagementLogin{ID: *current.ManagementID, UserID: current.UserID, SessionVersion: current.SessionVersion, ExpiresAt: current.ExpiresAt}
	scope := publicationwire.Scope{OwnerID: p.f.alice.Owner, TeamID: p.f.alice.Team, ExecutionID: p.review.ExecutionID}
	signed, e := a.signer.Sign(login, scope, publicationwire.ReviewPath, publicationwire.Empty{})
	if e != nil {
		t.Fatal(e)
	}
	var view PublicationReviewView
	if e = json.Unmarshal(a.call(t, publicationwire.ReviewPath, signed, 200), &view); e != nil || view.ReviewDigest != p.review.Digest() {
		t.Fatal("wrong review", e)
	}
	viaClient, e := a.ownerClient.Review(t.Context(), login, scope)
	if e != nil || viaClient != view {
		t.Fatal("real private client review mismatch", e)
	}
	if _, e = b.ownerClient.Review(t.Context(), login, scope); e == nil {
		t.Fatal("publisher client reviewed")
	}
	foreign := scope
	foreign.ExecutionID = p.f.bobExec
	bad, e := a.signer.Sign(login, foreign, publicationwire.ReviewPath, publicationwire.Empty{})
	if e != nil {
		t.Fatal(e)
	}
	a.call(t, publicationwire.ReviewPath, bad, 403)
	id := uuid.New()
	body := publicationwire.ApprovalRequest{RequestID: id, ReviewDigest: view.ReviewDigest}
	signedApproval, e := a.signer.Sign(login, scope, publicationwire.ApprovePath, body)
	if e != nil {
		t.Fatal(e)
	}
	var approved PublicationApprovalView
	if e = json.Unmarshal(a.call(t, publicationwire.ApprovePath, signedApproval, 200), &approved); e != nil || approved.RequestID != id || approved.State != "approval_recorded" {
		t.Fatal("wrong approval projection", e)
	}
	raw := a.call(t, publicationwire.ApprovePath, signedApproval, 200)
	var retry PublicationApprovalView
	if e = json.Unmarshal(raw, &retry); e != nil || retry != approved {
		t.Fatal("duplicate HTTP approval changed lifetime", e)
	}
	if strings.Contains(string(raw), login.ID.String()) || strings.Contains(string(raw), p.creds.ref.GenerationID.String()) {
		t.Fatal("private login or credential leaked")
	}
	clientApproval, e := a.ownerClient.Approve(t.Context(), login, scope, id, view.ReviewDigest)
	if e != nil || clientApproval != approved {
		t.Fatal("real private client approval mismatch", e)
	}
	statusProof, e := b.signer.Sign(login, scope, publicationwire.StatusPath, publicationwire.Empty{})
	if e != nil {
		t.Fatal(e)
	}
	var status PublicationStatus
	if e = json.Unmarshal(b.call(t, publicationwire.StatusPath, statusProof, 200), &status); e != nil || status.State != "approval_recorded" || status.PullURL != "" {
		t.Fatal("wrong status", status, e)
	}
	clientStatus, e := b.ownerClient.Status(t.Context(), login, scope)
	if e != nil || clientStatus.State != "approval_recorded" || clientStatus.PullURL != "" {
		t.Fatal("real private client status mismatch", e)
	}
	// Simulate actual logout (fixture only). A still-valid signed request
	// cannot reach the operation after the live browser login disappears.
	deletePublicationLogin(t, p, current)
	before, sourceReads := p.requests.Load(), p.f.gateway.requests.Load()
	a.call(t, publicationwire.ApprovePath, signedApproval, 403)
	b.call(t, publicationwire.StatusPath, statusProof, 403)
	if p.requests.Load() != before || p.f.gateway.requests.Load() != sourceReads || p.writes.Load() != 0 || p.f.gateway.writes.Load() != 0 {
		t.Fatal("revoked private request contacted provider")
	}
}
