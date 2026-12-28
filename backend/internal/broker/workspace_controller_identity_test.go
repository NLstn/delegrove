package broker

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestVerifyWorkspaceControllerIdentity(t *testing.T) {
	issuer, other := makeWorkloadCA(t), makeWorkloadCA(t)
	binding := "sha256:" + strings.Repeat("a", 64)
	holder := uuid.New()
	good := controllerCredential(t, issuer, binding, holder)
	got, e := VerifyWorkspaceControllerIdentity(good, issuer.cert)
	if e != nil || got.Binding != binding || got.HolderID != holder || !got.ExpiresAt.After(time.Now()) {
		t.Fatal("valid pinned identity not derived", e)
	}
	if _, e = VerifyWorkspaceControllerIdentity(good, other.cert); e == nil {
		t.Fatal("foreign issuer accepted")
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	combinedMust(t, e)
	bad := good
	bad.PrivateKey = key
	if _, e = VerifyWorkspaceControllerIdentity(bad, issuer.cert); e == nil {
		t.Fatal("wrong private key accepted")
	}
	bad = good
	bad.PrivateKey = (*ecdsa.PrivateKey)(nil)
	if _, e = VerifyWorkspaceControllerIdentity(bad, issuer.cert); e == nil {
		t.Fatal("nil key accepted")
	}
	makeLeaf := func(uri string, when time.Time, usage x509.ExtKeyUsage) tls.Certificate {
		u, e := url.Parse(uri)
		combinedMust(t, e)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(731), NotBefore: when.Add(-time.Hour), NotAfter: when, URIs: []*url.URL{u}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		der, e := x509.CreateCertificate(rand.Reader, leaf, issuer.cert, &key.PublicKey, issuer.key)
		combinedMust(t, e)
		return tls.Certificate{Certificate: [][]byte{der, issuer.cert.Raw}, PrivateKey: key}
	}
	uri := "spiffe://delegrove/controller/" + strings.TrimPrefix(binding, "sha256:") + "/" + holder.String()
	for _, bad := range []tls.Certificate{
		makeLeaf(uri, time.Now().Add(-time.Minute), x509.ExtKeyUsageClientAuth),
		makeLeaf(uri, time.Now().Add(time.Minute), x509.ExtKeyUsageServerAuth),
		makeLeaf("spiffe://delegrove/installation/"+holder.String(), time.Now().Add(time.Minute), x509.ExtKeyUsageClientAuth),
		makeLeaf(uri+"?foreign=true", time.Now().Add(time.Minute), x509.ExtKeyUsageClientAuth),
	} {
		if _, e = VerifyWorkspaceControllerIdentity(bad, issuer.cert); e == nil {
			t.Fatal("invalid controller identity accepted")
		}
	}
}
