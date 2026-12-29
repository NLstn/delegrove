package broker

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

// interactiveWorkloadProof is deliberately not a WorkloadProof accepted by
// the inference or MCP broker. Only a separate purpose-specific direct
// client issuer and exact canonical interactive URI can establish it.
// A bearer, header, source IP, ordinary workload cert or generic trusted CA
// chain is insufficient. No HTTP route or production signer uses it yet.
type interactiveWorkloadProof struct {
	executionID, podID   uuid.UUID
	binding              string
	certificateDigest    string
	certificateExpiresAt time.Time
}

type interactiveWorkloadVerifier struct {
	issuer  *x509.Certificate
	binding string
}

// Pin the designated private issuer and require separation from both
// existing controller and ordinary workload signing authorities. Comparing
// the public key also rejects a reissued CA certificate sharing their key.
func newInteractiveWorkloadVerifier(issuer, controller, oneShot *x509.Certificate, binding string) (*interactiveWorkloadVerifier, error) {
	if !model.ValidExecutionBinding(binding) {
		return nil, ErrInvalid
	}
	parse := func(c *x509.Certificate) (*x509.Certificate, error) {
		if c == nil || len(c.Raw) == 0 {
			return nil, ErrInvalid
		}
		pin, e := x509.ParseCertificate(bytes.Clone(c.Raw))
		if e != nil || !pin.BasicConstraintsValid || !pin.IsCA || pin.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, ErrInvalid
		}
		return pin, nil
	}
	pin, e := parse(issuer)
	if e != nil {
		return nil, e
	}
	other, e := parse(controller)
	if e != nil {
		return nil, e
	}
	legacy, e := parse(oneShot)
	if e != nil {
		return nil, e
	}
	if bytes.Equal(pin.RawSubjectPublicKeyInfo, other.RawSubjectPublicKeyInfo) ||
		bytes.Equal(pin.RawSubjectPublicKeyInfo, legacy.RawSubjectPublicKeyInfo) {
		return nil, ErrInvalid
	}
	return &interactiveWorkloadVerifier{issuer: pin, binding: binding}, nil
}

func (v *interactiveWorkloadVerifier) authenticate(r *http.Request) (interactiveWorkloadProof, error) {
	var out interactiveWorkloadProof
	if v == nil || v.issuer == nil || r == nil || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return out, ErrDenied
	}
	leaf := r.TLS.PeerCertificates[0]
	if leaf == nil || leaf.IsCA || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(leaf.UnknownExtKeyUsage) != 0 ||
		len(leaf.URIs) != 1 || len(leaf.DNSNames) != 0 || len(leaf.IPAddresses) != 0 || len(leaf.EmailAddresses) != 0 {
		return out, ErrDenied
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || leaf.CheckSignatureFrom(v.issuer) != nil {
		return out, ErrDenied
	}
	// Require TLS itself to have verified the exact direct issuer.
	// Even a different trusted chain or a general public CA is denied.
	verified := false
	for _, chain := range r.TLS.VerifiedChains {
		if len(chain) == 2 && bytes.Equal(chain[0].Raw, leaf.Raw) && bytes.Equal(chain[1].Raw, v.issuer.Raw) {
			verified = true
			break
		}
	}
	if !verified {
		return out, ErrDenied
	}
	uri := leaf.URIs[0]
	if uri == nil || uri.Scheme != "spiffe" || uri.Host != "delegrove" || uri.User != nil || uri.Opaque != "" || uri.RawPath != "" || uri.RawQuery != "" || uri.ForceQuery || uri.Fragment != "" {
		return out, ErrDenied
	}
	pieces := strings.Split(uri.Path, "/")
	if len(pieces) != 9 || pieces[0] != "" || pieces[1] != "installation" || pieces[3] != "pod" || pieces[5] != "execution" || pieces[7] != "interactive" || pieces[8] != "v1" {
		return out, ErrDenied
	}
	binding := "sha256:" + pieces[2]
	pod, e := uuid.Parse(pieces[4])
	if e != nil || pod == uuid.Nil || pod.String() != pieces[4] || binding != v.binding {
		return out, ErrDenied
	}
	execution, e := uuid.Parse(pieces[6])
	if e != nil || execution == uuid.Nil || execution.String() != pieces[6] {
		return out, ErrDenied
	}
	canonical := "spiffe://delegrove/installation/" + strings.TrimPrefix(binding, "sha256:") + "/pod/" + pod.String() + "/execution/" + execution.String() + "/interactive/v1"
	if uri.String() != canonical {
		return out, ErrDenied
	}
	digest := sha256.Sum256(leaf.Raw)
	return interactiveWorkloadProof{executionID: execution, podID: pod, binding: binding, certificateDigest: hex.EncodeToString(digest[:]), certificateExpiresAt: leaf.NotAfter.UTC()}, nil
}
