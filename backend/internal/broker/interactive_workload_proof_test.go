package broker

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestPrivateInteractiveMTLSProof(t *testing.T) {
	interactiveCA, legacyCA, controllerCA := makeWorkloadCA(t), makeWorkloadCA(t), makeWorkloadCA(t)
	binding := "sha256:" + strings.Repeat("a", 64)
	if _, e := newInteractiveWorkloadVerifier(legacyCA.cert, controllerCA.cert, legacyCA.cert, binding); e == nil {
		t.Fatal("ordinary issuer reused")
	}
	if _, e := newInteractiveWorkloadVerifier(controllerCA.cert, controllerCA.cert, legacyCA.cert, binding); e == nil {
		t.Fatal("controller issuer reused")
	}
	// Reissuing the ordinary signing key under a different CA name or
	// serial does not make it an independent interactive issuer.
	aliasTemplate := *legacyCA.cert
	aliasTemplate.SerialNumber = big.NewInt(999)
	aliasDER, e := x509.CreateCertificate(rand.Reader, &aliasTemplate, &aliasTemplate, legacyCA.key.Public(), legacyCA.key)
	if e != nil {
		t.Fatal(e)
	}
	alias, e := x509.ParseCertificate(aliasDER)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = newInteractiveWorkloadVerifier(alias, controllerCA.cert, legacyCA.cert, binding); e == nil {
		t.Fatal("reissued ordinary signing key accepted")
	}
	v, e := newInteractiveWorkloadVerifier(interactiveCA.cert, controllerCA.cert, legacyCA.cert, binding)
	if e != nil {
		t.Fatal(e)
	}
	pod, execution := uuid.New(), uuid.New()
	prefix := "spiffe://delegrove/installation/" + strings.TrimPrefix(binding, "sha256:") + "/pod/" + pod.String() + "/execution/" + execution.String()
	validURI := prefix + "/interactive/v1"
	leafAt := func(ca workloadCA, uri string) (tls.Certificate, interactiveWorkloadProof) {
		t.Helper()
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		u, e := url.Parse(uri)
		if e != nil {
			t.Fatal(e)
		}
		expiry := time.Now().UTC().Add(time.Minute).Truncate(time.Second)
		serial, e := rand.Int(rand.Reader, big.NewInt(1<<50))
		if e != nil {
			t.Fatal(e)
		}
		template := &x509.Certificate{SerialNumber: serial, NotBefore: time.Now().Add(-time.Minute), NotAfter: expiry, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{u}}
		der, e := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
		if e != nil {
			t.Fatal(e)
		}
		d := sha256.Sum256(der)
		return tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key}, interactiveWorkloadProof{execution, pod, binding, hex.EncodeToString(d[:]), expiry}
	}
	positive, want := leafAt(interactiveCA, validURI)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proof, e := v.authenticate(r)
		if e != nil {
			w.WriteHeader(403)
			return
		}
		if proof != want {
			// A negative fixture must actually be rejected by the
			// verifier, not just differ from this assertion's identity.
			w.WriteHeader(500)
			return
		}
		// The separate-purpose cert cannot pass the original inference URI parser.
		if _, e = verifiedWorkload(r); e == nil {
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(204)
	}))
	roots := interactiveCA.pool.Clone()
	// Intentionally trust both signing roots at TLS, then independently
	// prove that the private interactive verifier denies the wrong issuer.
	roots.AddCert(legacyCA.cert)
	roots.AddCert(controllerCA.cert)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	defer server.Close()
	check := func(cred tls.Certificate, status int) {
		t.Helper()
		client := inferenceClient(t, server, cred)
		res, e := client.Get(server.URL)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		if res.StatusCode != status {
			t.Fatalf("actual mTLS status=%d want %d", res.StatusCode, status)
		}
	}
	check(positive, 204)
	for _, tc := range []struct {
		ca  workloadCA
		uri string
	}{
		{legacyCA, validURI}, {controllerCA, validURI}, {interactiveCA, prefix},
		{interactiveCA, prefix + "/interactive/v2"}, {interactiveCA, validURI + "?mode=v1"},
		{interactiveCA, strings.Replace(validURI, strings.Repeat("a", 64), strings.Repeat("b", 64), 1)},
		{interactiveCA, strings.Replace(validURI, pod.String(), strings.ToUpper(pod.String()), 1)},
		{interactiveCA, strings.Replace(validURI, execution.String(), uuid.Nil.String(), 1)},
	} {
		bad, _ := leafAt(tc.ca, tc.uri)
		check(bad, 403)
	}
	fake := httptest.NewRequest("GET", "https://fixture.invalid", nil)
	fake.Header.Set("X-Execution-ID", execution.String())
	fake.Header.Set("Authorization", "Bearer "+strings.Repeat("a", 43))
	if _, e = v.authenticate(fake); e == nil {
		t.Fatal("header-only proof accepted")
	}
}
