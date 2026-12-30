package managementwire

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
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

func makeCA(t *testing.T) testCA {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	raw, e := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(raw)
	if e != nil {
		t.Fatal(e)
	}
	return testCA{cert, key}
}
func (c testCA) leaf(t *testing.T, uri string) tls.Certificate {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	u, e := url.Parse(uri)
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(5 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{u}}
	raw, e := x509.CreateCertificate(rand.Reader, cert, c.cert, &key.PublicKey, c.key)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{raw, c.cert.Raw}, PrivateKey: key}
}

func TestManagementAttestationActualMTLS(t *testing.T) {
	management, controller, oneShot, transfer, interactive := makeCA(t), makeCA(t), makeCA(t), makeCA(t), makeCA(t)
	binding := "sha256:" + strings.Repeat("a", 64)
	v, e := NewVerifier(binding, management.cert, controller.cert, oneShot.cert, transfer.cert, interactive.cert)
	if e != nil {
		t.Fatal(e)
	}
	for _, other := range []*x509.Certificate{controller.cert, oneShot.cert, transfer.cert, interactive.cert} {
		if _, e := NewVerifier(binding, other, controller.cert, oneShot.cert, transfer.cert, interactive.cert); e == nil {
			t.Fatal("other authority accepted")
		}
	}
	alias := *controller.cert
	alias.SerialNumber = big.NewInt(998)
	raw, e := x509.CreateCertificate(rand.Reader, &alias, &alias, &controller.key.PublicKey, controller.key)
	if e != nil {
		t.Fatal(e)
	}
	reissued, e := x509.ParseCertificate(raw)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := NewVerifier(binding, reissued, controller.cert, oneShot.cert, transfer.cert, interactive.cert); e == nil {
		t.Fatal("same key reissued accepted")
	}
	cred := management.leaf(t, managementURI(binding))
	s, e := NewSigner(binding, cred)
	if e != nil {
		t.Fatal(e)
	}
	otherCred := management.leaf(t, managementURI(binding))
	otherSigner, e := NewSigner(binding, otherCred)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := NewSigner(binding, management.leaf(t, managementURI(binding)+"?x=1")); e == nil {
		t.Fatal("ambiguous purpose accepted")
	}
	scope := Scope{OwnerID: uuid.New(), TeamID: uuid.New(), SessionID: uuid.New(), ExecutionID: uuid.New(), Fence: 5}
	login := model.ManagementLogin{ID: uuid.New(), UserID: scope.OwnerID, SessionVersion: 7, ExpiresAt: time.Now().Add(time.Hour)}
	body := MessageRequest{ID: uuid.New(), Text: "synthetic follow-up"}
	signed, e := s.Sign(login, scope, MessagePath, body)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := s.Sign(login, scope, MessagePath, MessageRequest{ID: uuid.New()}); e == nil {
		t.Fatal("empty command signed")
	}
	wrongOwner := scope
	wrongOwner.OwnerID = uuid.New()
	if _, e := s.Sign(login, wrongOwner, MessagePath, body); e == nil {
		t.Fatal("wrong owner signed")
	}
	seenCh := make(chan Verified, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proof, value, e := v.Verify(r)
		if e != nil {
			w.WriteHeader(403)
			return
		}
		if proof.Scope() != scope || proof.LoginID() != login.ID || proof.SessionVersion() != 7 || proof.Installation() != binding || proof.Path() != MessagePath || value != body {
			w.WriteHeader(500)
			return
		}
		seenCh <- proof
		w.WriteHeader(204)
	}))
	roots := x509.NewCertPool()
	for _, c := range []testCA{management, controller, oneShot, transfer, interactive} {
		roots.AddCert(c.cert)
	}
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	defer server.Close()
	call := func(c tls.Certificate, path string, p []byte, extra func(*http.Request), status int) {
		t.Helper()
		root := x509.NewCertPool()
		root.AddCert(server.Certificate())
		tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: root, Certificates: []tls.Certificate{c}}, DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		req, e := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+path, bytes.NewReader(p))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Content-Type", "application/json")
		if extra != nil {
			extra(req)
		}
		resp, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		resp.Body.Close()
		if resp.StatusCode != status {
			t.Fatalf("mTLS status %d want %d", resp.StatusCode, status)
		}
	}
	call(cred, MessagePath, signed, nil, 204)
	seen := <-seenCh
	if !seen.CurrentAt(time.Now()) || seen.CurrentAt(time.Now().Add(Lifetime+time.Second)) {
		t.Fatal("proof freshness incorrect")
	}
	call(otherCred, MessagePath, signed, nil, 403)
	otherSigned, e := otherSigner.Sign(login, scope, MessagePath, body)
	if e != nil {
		t.Fatal(e)
	}
	call(cred, MessagePath, otherSigned, nil, 403)
	call(controller.leaf(t, managementURI(binding)), MessagePath, signed, nil, 403)
	call(transfer.leaf(t, managementURI(binding)), MessagePath, signed, nil, 403)
	call(interactive.leaf(t, managementURI(binding)), MessagePath, signed, nil, 403)
	call(management.leaf(t, "spiffe://delegrove/installation/"+strings.Repeat("a", 64)+"/interactive/v1"), MessagePath, signed, nil, 403)
	call(cred, MessagePath+"?x=1", signed, nil, 403)
	call(cred, FinishPath, signed, nil, 403)
	call(cred, MessagePath, signed, func(r *http.Request) { r.Header.Set("Cookie", "fixture=not-allowed") }, 403)
	call(cred, MessagePath, signed, func(r *http.Request) { r.Header.Set("Authorization", "Bearer fixture") }, 403)
	call(cred, MessagePath, signed, func(r *http.Request) { r.Method = http.MethodGet }, 403)
	for _, mutate := range []func(*envelope){
		func(x *envelope) { x.Claim.Scope.Fence++ },
		func(x *envelope) { x.Claim.Scope.TeamID = uuid.New() },
		func(x *envelope) { x.Claim.LoginID = uuid.New() },
		func(x *envelope) { x.Body = []byte(`{"id":"` + body.ID.String() + `","text":"altered"}`) },
		func(x *envelope) { x.Signature[0] ^= 1 },
		func(x *envelope) { x.Claim.ExpiresMillis = time.Now().Add(time.Hour).UnixMilli() },
	} {
		var x envelope
		if e := json.Unmarshal(signed, &x); e != nil {
			t.Fatal(e)
		}
		mutate(&x)
		p, e := json.Marshal(x)
		if e != nil {
			t.Fatal(e)
		}
		call(cred, MessagePath, p, nil, 403)
	}
	// A validly signed stale claim is still denied, not merely a bad signature.
	var expired envelope
	if e := json.Unmarshal(signed, &expired); e != nil {
		t.Fatal(e)
	}
	expired.Claim.IssuedMillis = time.Now().Add(-2 * time.Minute).UnixMilli()
	expired.Claim.ExpiresMillis = time.Now().Add(-time.Second).UnixMilli()
	d, e := claimDigest(expired.Claim)
	if e != nil {
		t.Fatal(e)
	}
	expired.Signature, e = ecdsa.SignASN1(rand.Reader, cred.PrivateKey.(*ecdsa.PrivateKey), d[:])
	if e != nil {
		t.Fatal(e)
	}
	p, e := json.Marshal(expired)
	if e != nil {
		t.Fatal(e)
	}
	call(cred, MessagePath, p, nil, 403)
	call(cred, MessagePath, append(bytes.Clone(signed), ' '), nil, 403)
	r := httptest.NewRequest(http.MethodPost, MessagePath, bytes.NewReader(signed))
	r.Header.Set("Content-Type", "application/json")
	if _, _, e := v.Verify(r); !errors.Is(e, ErrDenied) {
		t.Fatal("header-only request accepted")
	}
}
