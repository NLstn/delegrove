package kubernetes

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func testCA(t *testing.T, n int64) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: "synthetic CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
func TestInstallationBinding(t *testing.T) {
	p := Policy{Namespace: "delegrove-sandbox-fixture", RuntimeClass: "delegrove-gvisor", Handler: "runsc", Pool: "fixture", ProbeImage: "registry.example.test/runner@sha256:" + strings.Repeat("a", 64), PIDLimit: 128}
	uid := uuid.NewString()
	ca1, ca2 := testCA(t, 1), testCA(t, 2)
	combine := func(a, b []byte) []byte { return append(append([]byte(nil), a...), b...) }
	a, err := InstallationBinding(p, uid, combine(ca1, ca2))
	if err != nil {
		t.Fatal(err)
	}
	b, err := InstallationBinding(p, uid, combine(ca2, combine(ca1, ca1)))
	if err != nil || a != b {
		t.Fatal("CA order/duplicates changed binding", err)
	}
	b, err = InstallationBinding(p, uid, ca1)
	if err != nil || a == b {
		t.Fatal("different CA set not bound", err)
	}
	b, err = InstallationBinding(p, uuid.NewString(), combine(ca1, ca2))
	if err != nil || a == b {
		t.Fatal("namespace incarnation not bound", err)
	}
	changed := p
	changed.PIDLimit = 64
	b, err = InstallationBinding(changed, uid, combine(ca1, ca2))
	if err != nil || a == b {
		t.Fatal("policy not bound", err)
	}
	for _, data := range [][]byte{nil, []byte("invalid"), combine([]byte("unexpected"), ca1), combine(ca1, []byte("trailing"))} {
		if _, err = InstallationBinding(p, uid, data); err == nil {
			t.Fatal("invalid CA accepted")
		}
	}
	if _, err = InstallationBinding(p, "not-a-uid", ca1); err == nil {
		t.Fatal("invalid namespace accepted")
	}
}
