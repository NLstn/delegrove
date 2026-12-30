package workspace

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

// PhaseAuthority owns a dedicated transfer client CA, NOT the inference,
// controller, server TLS or public Web PKI signer. Provisioning is an
// in-process trusted coordinator operation; no workload or browser route is
// mounted here. The coordinator must verify actual gated Pod admission and
// install the resulting certificate only in that Pod's separate Secret.
// The transfer listener receives only this verifier and public CA, not the
// signing key. A separate trusted controller can issue phase credentials.
type PhaseVerifier struct{ issuer *x509.Certificate }

type PhaseAuthority struct {
	verifier *PhaseVerifier
	key      *ecdsa.PrivateKey
}

func NewPhaseVerifier(issuer *x509.Certificate) (*PhaseVerifier, error) {
	if issuer == nil || len(issuer.Raw) == 0 {
		return nil, ErrUncertain
	}
	ca, e := x509.ParseCertificate(bytes.Clone(issuer.Raw))
	if e != nil || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, ErrUncertain
	}
	return &PhaseVerifier{issuer: ca}, nil
}

func NewPhaseAuthority(issuer *x509.Certificate, key *ecdsa.PrivateKey) (*PhaseAuthority, error) {
	v, e := NewPhaseVerifier(issuer)
	if e != nil || key == nil || key.Curve != elliptic.P256() || !key.PublicKey.Equal(v.issuer.PublicKey) {
		return nil, ErrUncertain
	}
	return &PhaseAuthority{verifier: v, key: key}, nil
}

func (a *PhaseAuthority) Verifier() *PhaseVerifier {
	if a == nil {
		return nil
	}
	return a.verifier
}

type PhaseCertificate struct {
	DER       []byte
	ExpiresAt time.Time
}

// IsIssuer compares the direct dedicated public CA, not a subject name.
func (a *PhaseVerifier) IsIssuer(issuer *x509.Certificate) bool {
	return a != nil && a.issuer != nil && issuer != nil && bytes.Equal(a.issuer.Raw, issuer.Raw)
}

// VerifyIssued validates a returned phase leaf independently of the issuing
// controller. It does not perform authorization; the journal separately
// pins the exact fingerprint and expiry before permitting activation.
func (a *PhaseVerifier) VerifyIssued(r Ref, id PhaseIdentity, csrDER, raw []byte, deadline time.Time) (PhaseCertificate, error) {
	var zero PhaseCertificate
	if a == nil || a.issuer == nil || len(raw) == 0 || len(raw) > 8192 || len(csrDER) == 0 || len(csrDER) > 4096 {
		return zero, ErrUncertain
	}
	uri, e := phaseURI(r, id)
	if e != nil {
		return zero, e
	}
	csr, e := x509.ParseCertificateRequest(csrDER)
	if e != nil || csr.CheckSignature() != nil || len(csr.Subject.Names) != 0 || len(csr.Extensions) != 0 || len(csr.Attributes) != 0 {
		return zero, ErrUncertain
	}
	key, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return zero, ErrUncertain
	}
	leaf, e := x509.ParseCertificate(raw)
	if e != nil || leaf.IsCA || !leaf.BasicConstraintsValid || len(leaf.Subject.Names) != 0 || len(leaf.URIs) != 1 || leaf.URIs[0].String() != uri.String() || len(leaf.DNSNames) != 0 || len(leaf.EmailAddresses) != 0 || len(leaf.IPAddresses) != 0 ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		!key.Equal(leaf.PublicKey) || leaf.CheckSignatureFrom(a.issuer) != nil || leaf.NotAfter.After(deadline) {
		return zero, ErrStale
	}
	roots := x509.NewCertPool()
	roots.AddCert(a.issuer)
	chains, e := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if e != nil {
		return zero, ErrStale
	}
	for _, chain := range chains {
		if len(chain) == 2 && bytes.Equal(chain[1].Raw, a.issuer.Raw) {
			return PhaseCertificate{DER: bytes.Clone(raw), ExpiresAt: leaf.NotAfter.UTC()}, nil
		}
	}
	return zero, ErrStale
}

// PhaseCredential is opaque proof obtained only from a successfully verified
// TLS client on the transfer listener. Request bodies/headers cannot make
// one. The journal separately verifies its exact committed fingerprint,
// phase identity, current authorization and original fenced lease on use.
type PhaseCredential struct {
	ref            Ref
	phase          string
	podUID         string
	identityDigest string
	fingerprint    string
	expiresAt      time.Time
}

func transferPhase(phase string) bool { return phase == Stage || phase == Collector }
func fingerprint(raw []byte) string   { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }

func (l *locked) phaseContentMiB() int64 {
	if l.plan.SizeMiB > l.session.ScratchMiB/2 {
		return 0
	}
	return min(int64(64), l.session.MemoryMiB/8, l.plan.SizeMiB/2)
}

func phaseURI(r Ref, id PhaseIdentity) (*url.URL, error) {
	if !validRef(r) || !transferPhase(id.Phase) || !exactID(id.PodUID) {
		return nil, ErrUncertain
	}
	d, e := digest(id)
	if e != nil {
		return nil, e
	}
	return url.Parse(fmt.Sprintf("spiffe://delegrove/workspace/%s/%s/%s/%s/%d/%s/%s/%s", id.Phase, r.ExecutionID, r.SessionID, r.HolderID, r.Fence, strings.TrimPrefix(r.Binding, "sha256:"), id.PodUID, d))
}

// Issue creates exactly one leaf for a verified, still-gated phase. No
// private key comes from the authority; the trusted coordinator supplies a
// signed empty-subject P256 CSR after observing the admitted Pod. A lost
// issuance reply holds the phase for cleanup rather than reissuing credentials.
func (a *PhaseAuthority) Issue(ctx context.Context, j *Journal, r Ref, id PhaseIdentity, csrDER []byte, controllerExpiry time.Time) (PhaseCertificate, error) {
	var out PhaseCertificate
	if a == nil || a.verifier == nil || j == nil || !transferPhase(id.Phase) || len(csrDER) == 0 || len(csrDER) > 4096 {
		return out, ErrUncertain
	}
	csr, e := x509.ParseCertificateRequest(csrDER)
	if e != nil || csr.CheckSignature() != nil || len(csr.Extensions) != 0 || len(csr.Attributes) != 0 || len(csr.Subject.Names) != 0 {
		return out, ErrUncertain
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return out, ErrUncertain
	}
	uri, e := phaseURI(r, id)
	if e != nil {
		return out, e
	}
	e = j.transaction(ctx, r, true, func(l *locked) error {
		p, all, e := l.phaseFor(id, false)
		if e != nil {
			return e
		}
		if e = l.readyFor(id.Phase, all); e != nil {
			return e
		}
		if l.phaseContentMiB() < 1 {
			return ErrUncertain
		}
		if p.BoundAt == nil || p.CredentialIssuedAt != nil || p.ActivationRequestedAt != nil || p.TerminalObservedAt != nil || p.NeverActivatedAt != nil || p.AbsentAt != nil ||
			l.now.Before(a.verifier.issuer.NotBefore) || !l.now.Before(a.verifier.issuer.NotAfter) || !l.now.Before(controllerExpiry) {
			return ErrStale
		}
		expiry := l.now.Add(10 * time.Minute)
		for _, limit := range []time.Time{a.verifier.issuer.NotAfter, controllerExpiry, l.lease.Deadline} {
			if limit.Before(expiry) {
				expiry = limit
			}
		}
		expiry = expiry.UTC().Truncate(time.Second)
		if !expiry.After(l.now) {
			return ErrStale
		}
		serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if e != nil || serial.Sign() == 0 {
			return ErrUncertain
		}
		notBefore := l.now.Add(-30 * time.Second)
		if notBefore.Before(a.verifier.issuer.NotBefore) {
			notBefore = a.verifier.issuer.NotBefore
		}
		tmpl := &x509.Certificate{SerialNumber: serial, NotBefore: notBefore, NotAfter: expiry, URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
		raw, e := x509.CreateCertificate(rand.Reader, tmpl, a.verifier.issuer, pub, a.key)
		if e != nil {
			return ErrUncertain
		}
		if e = l.phaseUpdate(p, map[string]any{"credential_issued_at": l.now, "credential_expires_at": expiry, "credential_digest": fingerprint(raw)}); e != nil {
			return e
		}
		out = PhaseCertificate{DER: raw, ExpiresAt: expiry}
		return nil
	})
	if e != nil {
		return PhaseCertificate{}, e
	}
	return out, nil
}

// Authenticate accepts only the dedicated direct issuer, an exact canonical
// workspace URI and a verified TLS leaf. It rejects inference/controller
// certificates even if their CA was accidentally put into TLS ClientCAs.
func (a *PhaseVerifier) Authenticate(r *http.Request) (PhaseCredential, error) {
	var out PhaseCredential
	if a == nil || a.issuer == nil || r == nil || r.TLS == nil || (len(r.TLS.PeerCertificates) < 1 || len(r.TLS.PeerCertificates) > 2) || len(r.TLS.VerifiedChains) == 0 {
		return out, ErrStale
	}
	leaf := r.TLS.PeerCertificates[0]
	if len(r.TLS.PeerCertificates) == 2 && (r.TLS.PeerCertificates[1] == nil || !bytes.Equal(r.TLS.PeerCertificates[1].Raw, a.issuer.Raw)) {
		return out, ErrStale
	}
	if leaf == nil || leaf.IsCA || len(leaf.URIs) != 1 || len(leaf.DNSNames) != 0 || len(leaf.EmailAddresses) != 0 || len(leaf.IPAddresses) != 0 ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || leaf.KeyUsage != x509.KeyUsageDigitalSignature {
		return out, ErrStale
	}
	trusted := false
	for _, chain := range r.TLS.VerifiedChains {
		if len(chain) == 2 && bytes.Equal(chain[0].Raw, leaf.Raw) && bytes.Equal(chain[1].Raw, a.issuer.Raw) {
			trusted = true
		}
	}
	if !trusted || leaf.CheckSignatureFrom(a.issuer) != nil {
		return out, ErrStale
	}
	u := leaf.URIs[0]
	if u == nil || u.Scheme != "spiffe" || u.Host != "delegrove" || u.User != nil || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return out, ErrStale
	}
	p := strings.Split(u.Path, "/")
	if len(p) != 10 || p[0] != "" || p[1] != "workspace" || !transferPhase(p[2]) || !exactID(p[3]) || !exactID(p[4]) || !exactID(p[5]) || !exactID(p[8]) || !hashValid(p[9], 32) {
		return out, ErrStale
	}
	fence, e := strconv.ParseInt(p[6], 10, 64)
	if e != nil || fence <= 0 || strconv.FormatInt(fence, 10) != p[6] {
		return out, ErrStale
	}
	ref := Ref{ExecutionID: uuid.MustParse(p[3]), SessionID: uuid.MustParse(p[4]), HolderID: uuid.MustParse(p[5]), Fence: fence, Binding: "sha256:" + p[7]}
	if !validRef(ref) {
		return out, ErrStale
	}
	return PhaseCredential{ref: ref, phase: p[2], podUID: p[8], identityDigest: p[9], fingerprint: fingerprint(leaf.Raw), expiresAt: leaf.NotAfter.UTC()}, nil
}

func (l *locked) authenticatedPhase(c PhaseCredential, kind string) (*model.WorkspacePhase, PhaseIdentity, error) {
	var zero PhaseIdentity
	if (c.phase == Stage && kind != SenderProof && kind != ReceiverProof) || (c.phase == Collector && kind != CollectorProof) || !transferPhase(c.phase) || !l.now.Before(c.expiresAt) {
		return nil, zero, ErrStale
	}
	if e := l.authorize(); e != nil {
		return nil, zero, e
	}
	all, e := l.phases()
	if e != nil {
		return nil, zero, e
	}
	p := all[c.phase]
	if p == nil || p.PodUID != c.podUID || p.BoundAt == nil || p.ActivatedAt == nil || p.ActivationRequestedAt == nil ||
		p.TerminalObservedAt != nil || p.NeverActivatedAt != nil || p.AbsentAt != nil || p.CredentialIssuedAt == nil || p.SecretCreateRequestedAt == nil ||
		p.CredentialExpiresAt == nil || !p.CredentialExpiresAt.Equal(c.expiresAt) || p.CredentialDigest != c.fingerprint {
		return nil, zero, ErrStale
	}
	if e = l.readyFor(c.phase, all); e != nil {
		return nil, zero, e
	}
	if l.phaseContentMiB() < 1 {
		return nil, zero, ErrUncertain
	}
	id := l.identity(p)
	d, e := digest(id)
	if e != nil || d != c.identityDigest {
		return nil, zero, ErrStale
	}
	return p, id, nil
}

// PhaseGrant is a short-lived internal authorization observation, not a
// capability. Every use must revalidate the opaque credential and journal.
type PhaseGrant struct {
	Ref        Ref
	Identity   PhaseIdentity
	ContentMiB int64
	Suspended  bool
}

// AuthorizePhase checks the exact active certificate and returns the bounded
// content ceiling used by both trusted transfer helpers. It may run within
// the broker's existing trusted transaction; no upstream I/O occurs here.
func (j *Journal) AuthorizePhase(ctx context.Context, c PhaseCredential, kind string) (PhaseGrant, error) {
	var grant PhaseGrant
	e := j.transaction(ctx, c.ref, true, func(l *locked) error {
		_, id, e := l.authenticatedPhase(c, kind)
		if e != nil {
			return e
		}
		content := l.phaseContentMiB()
		if content < 1 {
			return ErrUncertain
		}
		grant = PhaseGrant{Ref: c.ref, Identity: id, ContentMiB: content, Suspended: c.phase == Collector && l.lease.Result == model.Suspended}
		return nil
	})
	if e != nil {
		return PhaseGrant{}, e
	}
	return grant, nil
}

// CheckPhaseCredential is a short fenced read for starting and rechecking
// byte transport. It is not a durable transfer acknowledgement.
func (j *Journal) CheckPhaseCredential(ctx context.Context, c PhaseCredential, kind string) (Ref, PhaseIdentity, error) {
	grant, e := j.AuthorizePhase(ctx, c, kind)
	return grant.Ref, grant.Identity, e
}

// RecordAuthenticatedTransfer validates the same opaque TLS proof and exact
// receipt within the journal's locked transaction. The trusted verifier must
// independently prove the actual sender/receiver or collector bytes and
// source authority. Neither client proof nor certificate is sufficient alone.
func (j *Journal) RecordAuthenticatedTransfer(ctx context.Context, c PhaseCredential, kind string, evidence TransferEvidence, verify TransferVerifier) error {
	if kind != ReceiverProof && kind != CollectorProof {
		return ErrStale
	}
	return j.transaction(ctx, c.ref, true, func(l *locked) error {
		p, id, e := l.authenticatedPhase(c, kind)
		if e != nil {
			return e
		}
		if id != evidence.Identity {
			return ErrStale
		}
		return l.recordTransfer(p, kind, evidence, verify)
	})
}
