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

func TestConfiguredOwnerManagement(t *testing.T) {
	values := map[string]string{}
	get := func(k string) string { return values[k] }
	if c, b, e := configuredOwnerManagement(get); c != nil || b != "" || e != nil {
		t.Fatal("default management enabled", e)
	}
	values[managementRestorableEnv] = "1"
	if _, _, e := configuredOwnerManagement(get); e == nil {
		t.Fatal("restorable flag alone accepted")
	}
	delete(values, managementRestorableEnv)
	values[managementConfirmEnv] = "1"
	if _, _, e := configuredOwnerManagement(get); e == nil {
		t.Fatal("partial configuration accepted")
	}
	dir := t.TempDir()
	put := func(name string, b []byte, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, b, mode); e != nil {
			t.Fatal(e)
		}
		return p
	}
	ca := func() (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
		raw, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		if e != nil {
			t.Fatal(e)
		}
		cert, e := x509.ParseCertificate(raw)
		if e != nil {
			t.Fatal(e)
		}
		return cert, k, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})
	}
	clientCA, clientCAKey, clientRaw := ca()
	_, _, serverRaw := ca()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	binding := "sha256:" + strings.Repeat("a", 64)
	uri, e := url.Parse("spiffe://delegrove/installation/" + strings.Repeat("a", 64) + "/management/v1")
	if e != nil {
		t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{uri}}
	raw, e := x509.CreateCertificate(rand.Reader, leaf, clientCA, &k.PublicKey, clientCAKey)
	if e != nil {
		t.Fatal(e)
	}
	kder, e := x509.MarshalPKCS8PrivateKey(k)
	if e != nil {
		t.Fatal(e)
	}
	values[managementCertEnv] = put("client.pem", append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), clientRaw...), 0644)
	values[managementKeyEnv] = put("client.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0600)
	values[managementRootEnv] = put("server-ca.pem", serverRaw, 0644)
	values[managementOriginEnv] = "https://127.0.0.1:19445"
	values[managementBindingEnv] = binding
	values["SCHEMA_MANAGED_EXTERNALLY"] = "1"
	c, b, e := configuredOwnerManagement(get)
	if e != nil || c == nil || b != binding {
		t.Fatal("qualified private management client rejected", e)
	}
	c.Close()
	values[managementRestorableEnv] = "1"
	c, b, e = configuredOwnerManagement(get)
	if e != nil || c == nil || b != binding {
		t.Fatal("explicit restorable config rejected", e)
	}
	c.Close()
	delete(values, managementRestorableEnv)
	for _, bad := range []struct{ k, v string }{
		{managementConfirmEnv, "0"},
		{managementRestorableEnv, "true"},
		{managementOriginEnv, "https://external.example.test:443"},
		{managementOriginEnv, "https://127.0.0.1:19445/path"},
		{managementBindingEnv, "sha256:" + strings.Repeat("b", 64)},
		{"SCHEMA_MANAGED_EXTERNALLY", "0"},
		{"ALLOW_LOCAL_DEV", "1"},
		{managementRootEnv, put("wrong-root.pem", clientRaw, 0644)},
	} {
		prior := values[bad.k]
		values[bad.k] = bad.v
		if c, _, e := configuredOwnerManagement(get); e == nil {
			c.Close()
			t.Fatal("unsafe management config accepted", bad.k)
		}
		values[bad.k] = prior
	}
	if e := os.Chmod(values[managementKeyEnv], 0644); e != nil {
		t.Fatal(e)
	}
	if c, _, e := configuredOwnerManagement(get); e == nil {
		c.Close()
		t.Fatal("unprotected management key accepted")
	}
}
