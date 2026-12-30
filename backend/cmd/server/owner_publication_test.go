package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConfiguredOwnerPublication(t *testing.T) {
	values := map[string]string{}
	get := func(k string) string { return values[k] }
	if p, e := configuredOwnerPublication(get); e != nil || p != nil {
		t.Fatal("default publication enabled", e)
	}
	values[publicationConfirmEnv] = "1"
	if _, e := configuredOwnerPublication(get); e == nil {
		t.Fatal("partial publication enabled")
	}
	values[publicationBindingEnv] = "sha256:" + strings.Repeat("a", 64)
	values["SCHEMA_MANAGED_EXTERNALLY"] = "1"
	dir := t.TempDir()
	put := func(name string, raw []byte, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, raw, mode); e != nil {
			t.Fatal(e)
		}
		return p
	}
	ca := func() (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
		raw, e := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
		if e != nil {
			t.Fatal(e)
		}
		c, e = x509.ParseCertificate(raw)
		if e != nil {
			t.Fatal(e)
		}
		return c, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})
	}
	makeIdentity := func(prefix, role, origin string, issuer *x509.Certificate, issuerKey *ecdsa.PrivateKey, issuerPEM []byte) {
		t.Helper()
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		u, e := url.Parse("spiffe://delegrove/installation/" + strings.Repeat("a", 64) + "/publication/v1/" + role)
		if e != nil {
			t.Fatal(e)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), URIs: []*url.URL{u}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		raw, e := x509.CreateCertificate(rand.Reader, leaf, issuer, &key.PublicKey, issuerKey)
		if e != nil {
			t.Fatal(e)
		}
		der, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			t.Fatal(e)
		}
		_, _, root := ca()
		values[prefix+"ORIGIN"] = origin
		values[prefix+"CLIENT_CERT_FILE"] = put(role+"-client.pem", append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), issuerPEM...), 0644)
		values[prefix+"CLIENT_KEY_FILE"] = put(role+"-client.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600)
		values[prefix+"SERVER_CA_FILE"] = put(role+"-server.pem", root, 0644)
	}
	a, akey, araw := ca()
	b, bkey, braw := ca()
	makeIdentity(publicationApproverPrefix, "approver", "https://127.0.0.1:19450", a, akey, araw)
	makeIdentity(publicationStatusPrefix, "publisher", "https://127.0.0.1:19451", b, bkey, braw)
	p, e := configuredOwnerPublication(get)
	if e != nil || p == nil {
		t.Fatal("qualified clients refused", e)
	}
	p.Close()
	for _, bad := range []struct{ k, v string }{
		{publicationConfirmEnv, "0"}, {publicationBindingEnv, "sha256:" + strings.Repeat("b", 64)}, {"SCHEMA_MANAGED_EXTERNALLY", "0"}, {"ALLOW_LOCAL_DEV", "1"},
		{publicationStatusPrefix + "ORIGIN", values[publicationApproverPrefix+"ORIGIN"]}, {publicationStatusPrefix + "ORIGIN", "https://example.test:443"}, {publicationStatusPrefix + "ORIGIN", "https://127.0.0.1:19451/path"},
		{publicationApproverPrefix + "SERVER_CA_FILE", put("wrong-root.pem", braw, 0644)}, {managementCertEnv, values[publicationApproverPrefix+"CLIENT_CERT_FILE"]},
	} {
		old := values[bad.k]
		values[bad.k] = bad.v
		if p, e := configuredOwnerPublication(get); e == nil {
			p.Close()
			t.Fatal("unsafe publication config accepted", bad.k)
		}
		values[bad.k] = old
	}
	// Distinct files and a different leaf of correct role still cannot share
	// direct issuer keys with the other publication client.
	makeIdentity(publicationStatusPrefix, "publisher", "https://127.0.0.1:19451", a, akey, araw)
	if p, e := configuredOwnerPublication(get); e == nil {
		p.Close()
		t.Fatal("shared publication issuer accepted")
	}
}
