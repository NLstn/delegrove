package broker

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"reflect"
	"time"

	"github.com/google/uuid"
)

// WorkspaceControllerIdentity is a non-secret local identity derived from
// the worker's actual dedicated controller credential. The server still
// independently verifies the authenticated TLS leaf and current journal.
type WorkspaceControllerIdentity struct {
	Binding   string
	HolderID  uuid.UUID
	ExpiresAt time.Time
}

// VerifyWorkspaceControllerIdentity validates the direct issuer, purpose,
// validity and private-key match before a disposable worker can reserve
// capacity. Never generate a random holder unrelated to its mTLS leaf.
func VerifyWorkspaceControllerIdentity(identity tls.Certificate, issuer *x509.Certificate) (WorkspaceControllerIdentity, error) {
	var out WorkspaceControllerIdentity
	if issuer == nil || !issuer.IsCA || issuer.KeyUsage&x509.KeyUsageCertSign == 0 || len(issuer.Raw) == 0 || len(identity.Certificate) < 1 || len(identity.Certificate) > 2 || identity.PrivateKey == nil {
		return out, ErrInvalid
	}
	pin, e := x509.ParseCertificate(bytes.Clone(issuer.Raw))
	if e != nil {
		return out, ErrInvalid
	}
	if len(identity.Certificate) == 2 && !bytes.Equal(identity.Certificate[1], pin.Raw) {
		return out, ErrDenied
	}
	leaf, e := x509.ParseCertificate(identity.Certificate[0])
	if e != nil || leaf.IsCA || leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || leaf.CheckSignatureFrom(pin) != nil {
		return out, ErrDenied
	}
	roots := x509.NewCertPool()
	roots.AddCert(pin)
	chains, e := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if e != nil || len(chains) != 1 || len(chains[0]) != 2 || !bytes.Equal(chains[0][1].Raw, pin.Raw) {
		return out, ErrDenied
	}
	key, ok := identity.PrivateKey.(crypto.Signer)
	if !ok || reflect.ValueOf(key).Kind() == reflect.Ptr && reflect.ValueOf(key).IsNil() {
		return out, ErrDenied
	}
	actual, e := x509.MarshalPKIXPublicKey(key.Public())
	if e != nil {
		return out, ErrDenied
	}
	want, e := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if e != nil || !bytes.Equal(actual, want) {
		return out, ErrDenied
	}
	// Reuse the canonical SPIFFE parser used on authenticated requests.
	proof, e := controllerLeafIdentity(leaf)
	if e != nil {
		return out, e
	}
	return WorkspaceControllerIdentity{Binding: proof.binding, HolderID: proof.holder, ExpiresAt: proof.expiresAt}, nil
}
