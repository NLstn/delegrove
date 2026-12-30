package publicationwire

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

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func makeCA(t *testing.T, name string) testCA {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	raw, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	parsed, e := x509.ParseCertificate(raw)
	if e != nil {
		t.Fatal(e)
	}
	return testCA{parsed, key}
}
func makeLeaf(t *testing.T, ca testCA, uri string) tls.Certificate {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	u, e := url.Parse(uri)
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), URIs: []*url.URL{u}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	raw, e := x509.CreateCertificate(rand.Reader, cert, ca.cert, &key.PublicKey, ca.key)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{raw, ca.cert.Raw}, PrivateKey: key}
}

func TestPublicationAttestationExactRoleScopeAndTLS(t *testing.T) {
	binding := "sha256:" + strings.Repeat("a", 64)
	cas := make([]testCA, 7)
	for i := range cas {
		cas[i] = makeCA(t, fmt.Sprintf("disposable-%d", i))
	}
	approver, publisher := model.PublicationApprover, model.PublicationPublisher
	aCert := makeLeaf(t, cas[0], publicationURI(binding, approver))
	pCert := makeLeaf(t, cas[1], publicationURI(binding, publisher))
	otherCert := makeLeaf(t, cas[0], publicationURI(binding, approver))
	aSigner, e := NewSigner(binding, approver, aCert)
	if e != nil {
		t.Fatal(e)
	}
	pSigner, e := NewSigner(binding, publisher, pCert)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = NewSigner(binding, publisher, aCert); e == nil {
		t.Fatal("cross-purpose signer accepted")
	}
	aVerifier, e := NewVerifier(binding, approver, cas[0].cert, cas[1].cert, cas[2].cert, cas[3].cert, cas[4].cert, cas[5].cert, cas[6].cert)
	if e != nil {
		t.Fatal(e)
	}
	pVerifier, e := NewVerifier(binding, publisher, cas[1].cert, cas[0].cert, cas[2].cert, cas[3].cert, cas[4].cert, cas[5].cert, cas[6].cert)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = NewVerifier(binding, approver, cas[0].cert, cas[1].cert, cas[0].cert, cas[3].cert, cas[4].cert, cas[5].cert, cas[6].cert); e == nil {
		t.Fatal("management issuer shared")
	}
	scope := Scope{OwnerID: uuid.New(), TeamID: uuid.New(), ExecutionID: uuid.New()}
	login := model.ManagementLogin{ID: uuid.New(), UserID: scope.OwnerID, SessionVersion: 9, ExpiresAt: time.Now().Add(25 * time.Second)}
	approval := ApprovalRequest{RequestID: uuid.New(), ReviewDigest: strings.Repeat("b", 64)}
	signed, e := aSigner.Sign(login, scope, ApprovePath, approval)
	if e != nil {
		t.Fatal(e)
	}
	rawStatus, e := pSigner.Sign(login, scope, StatusPath, Empty{})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = aSigner.Sign(login, scope, StatusPath, Empty{}); e == nil {
		t.Fatal("approver signed status")
	}
	if _, e = pSigner.Sign(login, scope, ApprovePath, approval); e == nil {
		t.Fatal("publisher signed approval")
	}
	foreign := scope
	foreign.OwnerID = uuid.New()
	if _, e = aSigner.Sign(login, foreign, ApprovePath, approval); e == nil {
		t.Fatal("foreign login signed")
	}
	if _, e = aSigner.Sign(login, scope, ApprovePath, map[string]any{"requestId": approval.RequestID, "reviewDigest": approval.ReviewDigest, "ownerId": scope.OwnerID}); e == nil {
		t.Fatal("browser supplied owner accepted")
	}
	pool := x509.NewCertPool()
	pool.AddCert(cas[0].cert)
	pool.AddCert(cas[1].cert)
	makeServer := func(v *Verifier) *httptest.Server {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			verified, body, e := v.Verify(r)
			if e != nil {
				w.WriteHeader(403)
				return
			}
			if verified.Scope() != scope || verified.LoginID() != login.ID || verified.SessionVersion() != login.SessionVersion || verified.ExpiresAt().After(login.ExpiresAt) || !verified.CurrentAt(time.Now()) || verified.Role() != v.Role() {
				t.Error("wrong proof scope or expiry")
				w.WriteHeader(500)
				return
			}
			if r.URL.Path == ApprovePath && body != approval {
				t.Error("wrong body")
				w.WriteHeader(500)
				return
			}
			w.WriteHeader(204)
		}))
		s.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS12}
		s.StartTLS()
		t.Cleanup(s.Close)
		return s
	}
	as, ps := makeServer(aVerifier), makeServer(pVerifier)
	send := func(s *httptest.Server, cert tls.Certificate, path string, raw []byte, extra bool, want int) {
		t.Helper()
		tr := s.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig = tr.TLSClientConfig.Clone()
		tr.TLSClientConfig.Certificates = []tls.Certificate{cert}
		c := &http.Client{Transport: tr}
		defer tr.CloseIdleConnections()
		req, e := http.NewRequestWithContext(t.Context(), http.MethodPost, s.URL+path, bytes.NewReader(raw))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Content-Type", "application/json")
		if extra {
			req.Header.Set("Cookie", "synthetic-canary")
		}
		res, e := c.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("path %s got %d want %d", path, res.StatusCode, want)
		}
	}
	send(as, aCert, ApprovePath, signed, false, 204)
	send(ps, pCert, StatusPath, rawStatus, false, 204)
	send(as, aCert, ReviewPath, signed, false, 403)
	send(ps, pCert, ApprovePath, signed, false, 403)
	send(as, pCert, ApprovePath, signed, false, 403)
	send(as, otherCert, ApprovePath, signed, false, 403)
	send(as, aCert, ApprovePath+"?x=1", signed, false, 403)
	send(as, aCert, ApprovePath, signed, true, 403)
	var tampered envelope
	if e = json.Unmarshal(signed, &tampered); e != nil {
		t.Fatal(e)
	}
	tampered.Claim.Scope.TeamID = uuid.New()
	changed, _ := json.Marshal(tampered)
	send(as, aCert, ApprovePath, changed, false, 403)
	if e = json.Unmarshal(signed, &tampered); e != nil {
		t.Fatal(e)
	}
	tampered.Body = json.RawMessage(`{"requestId":"` + approval.RequestID.String() + `","reviewDigest":"` + strings.Repeat("c", 64) + `"}`)
	changed, _ = json.Marshal(tampered)
	send(as, aCert, ApprovePath, changed, false, 403)
	duplicate := []byte(strings.Replace(string(signed), `"role":"approver"`, `"role":"approver","role":"approver"`, 1))
	send(as, aCert, ApprovePath, duplicate, false, 403)
	if (Verified{}).CurrentAt(time.Now()) {
		t.Fatal("empty proof current")
	}
}
