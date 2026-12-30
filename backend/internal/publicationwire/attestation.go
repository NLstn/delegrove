// Package publicationwire is the private, purpose-separated owner API
// protocol for draft publication. It is not a browser, management, workload
// or general provider endpoint. Approval is not a publication receipt.
package publicationwire

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

const (
	ReviewPath  = "/internal/publication/v1/review"
	ApprovePath = "/internal/publication/v1/approve"
	StatusPath  = "/internal/publication/v1/status"
	InspectPath = "/internal/publication/v1/inspect"
	MaxBody     = 4096
	Lifetime    = 100 * time.Second
)

var ErrInvalid = errors.New("invalid private publication request")
var ErrDenied = errors.New("private publication authorization denied")
var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

func validRole(role model.PublicationRole) bool {
	return role == model.PublicationApprover || role == model.PublicationPublisher
}
func ValidPath(role model.PublicationRole, path string) bool {
	return (role == model.PublicationApprover && (path == ReviewPath || path == ApprovePath)) || (role == model.PublicationPublisher && (path == StatusPath || path == InspectPath))
}

type Scope struct {
	OwnerID     uuid.UUID `json:"ownerId"`
	TeamID      uuid.UUID `json:"teamId"`
	ExecutionID uuid.UUID `json:"executionId"`
}

func (s Scope) Valid() bool {
	return s.OwnerID != uuid.Nil && s.TeamID != uuid.Nil && s.ExecutionID != uuid.Nil
}
func (s Scope) OwnerScope() model.Scope { return model.Scope{Owner: s.OwnerID, Team: s.TeamID} }

type Empty struct{}
type ApprovalRequest struct {
	RequestID    uuid.UUID `json:"requestId"`
	ReviewDigest string    `json:"reviewDigest"`
}

func (a ApprovalRequest) Valid() bool {
	return a.RequestID != uuid.Nil && digestPattern.MatchString(a.ReviewDigest)
}

// Strict bounded canonical JSON rejects duplicate/unknown fields and
// alternate encodings before verifying the typed signed operation.
func DecodeCanonical(r io.Reader, dst any) error {
	if r == nil {
		return ErrInvalid
	}
	raw, e := io.ReadAll(io.LimitReader(r, MaxBody+1))
	defer clear(raw)
	if e != nil || len(raw) == 0 || len(raw) > MaxBody {
		return ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	canonical, e := json.Marshal(dst)
	defer clear(canonical)
	if e != nil || !bytes.Equal(raw, canonical) {
		return ErrInvalid
	}
	return nil
}
func DecodeOperation(role model.PublicationRole, path string, raw []byte) (any, error) {
	if !ValidPath(role, path) {
		return nil, ErrInvalid
	}
	if path == ApprovePath {
		var a ApprovalRequest
		if DecodeCanonical(bytes.NewReader(raw), &a) == nil && a.Valid() {
			return a, nil
		}
	} else {
		var empty Empty
		if DecodeCanonical(bytes.NewReader(raw), &empty) == nil {
			return empty, nil
		}
	}
	return nil, ErrInvalid
}

type claim struct {
	Installation      string                `json:"installation"`
	Role              model.PublicationRole `json:"role"`
	LoginID           uuid.UUID             `json:"loginId"`
	SessionVersion    uint64                `json:"sessionVersion"`
	Scope             Scope                 `json:"scope"`
	Path              string                `json:"path"`
	BodySHA256        string                `json:"bodySha256"`
	CertificateSHA256 string                `json:"certificateSha256"`
	Nonce             uuid.UUID             `json:"nonce"`
	IssuedMillis      int64                 `json:"issuedMillis"`
	ExpiresMillis     int64                 `json:"expiresMillis"`
}
type envelope struct {
	Claim     claim           `json:"claim"`
	Body      json.RawMessage `json:"body"`
	Signature []byte          `json:"signature"`
}

func sum(raw []byte) string { d := sha256.Sum256(raw); return hex.EncodeToString(d[:]) }
func claimDigest(c claim) ([32]byte, error) {
	raw, e := json.Marshal(c)
	if e != nil {
		return [32]byte{}, ErrInvalid
	}
	defer clear(raw)
	h := sha256.New()
	h.Write([]byte("delegrove-private-publication-v1\x00"))
	h.Write(raw)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}
func publicationURI(binding string, role model.PublicationRole) string {
	return "spiffe://delegrove/installation/" + strings.TrimPrefix(binding, "sha256:") + "/publication/v1/" + string(role)
}
func validLeaf(leaf *x509.Certificate, binding string, role model.PublicationRole, now time.Time) bool {
	if leaf == nil || !model.ValidExecutionBinding(binding) || !validRole(role) || leaf.IsCA || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(leaf.UnknownExtKeyUsage) != 0 ||
		len(leaf.URIs) != 1 || leaf.URIs[0] == nil || leaf.URIs[0].String() != publicationURI(binding, role) ||
		len(leaf.DNSNames) != 0 || len(leaf.IPAddresses) != 0 || len(leaf.EmailAddresses) != 0 ||
		now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return false
	}
	key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	return ok && key.Curve == elliptic.P256() && key.Curve.IsOnCurve(key.X, key.Y)
}

type Signer struct {
	binding string
	role    model.PublicationRole
	leaf    *x509.Certificate
	key     *ecdsa.PrivateKey
}

func (*Signer) String() string   { return "[private publication signer]" }
func (*Signer) GoString() string { return "[private publication signer]" }
func NewSigner(binding string, role model.PublicationRole, identity tls.Certificate) (*Signer, error) {
	if len(identity.Certificate) == 0 {
		return nil, ErrInvalid
	}
	leaf, e := x509.ParseCertificate(bytes.Clone(identity.Certificate[0]))
	key, ok := identity.PrivateKey.(*ecdsa.PrivateKey)
	if e != nil || !ok || key == nil || key.Curve != elliptic.P256() || key.X == nil || key.Y == nil || key.D == nil || !validLeaf(leaf, binding, role, time.Now()) || !key.PublicKey.Equal(leaf.PublicKey) {
		return nil, ErrInvalid
	}
	return &Signer{binding: binding, role: role, leaf: leaf, key: key}, nil
}

// The API must populate login and scope only from its verified cookie and
// current team. The signed target is never supplied by a provider or agent.
func (s *Signer) Sign(login model.ManagementLogin, scope Scope, path string, body any) ([]byte, error) {
	now := time.Now()
	if s == nil || s.key == nil || !validLeaf(s.leaf, s.binding, s.role, now) || !ValidPath(s.role, path) ||
		!scope.Valid() || scope.OwnerID != login.UserID || login.ID == uuid.Nil || !login.ExpiresAt.After(now) {
		return nil, ErrDenied
	}
	raw, e := json.Marshal(body)
	if e != nil || len(raw) == 0 || len(raw) > MaxBody-2048 {
		return nil, ErrInvalid
	}
	defer clear(raw)
	if _, e = DecodeOperation(s.role, path, raw); e != nil {
		return nil, e
	}
	until := now.Add(Lifetime)
	for _, limit := range []time.Time{login.ExpiresAt, s.leaf.NotAfter} {
		if limit.Before(until) {
			until = limit
		}
	}
	if until.UnixMilli() <= now.UnixMilli() {
		return nil, ErrDenied
	}
	nonce, e := uuid.NewRandom()
	if e != nil {
		return nil, ErrInvalid
	}
	c := claim{Installation: s.binding, Role: s.role, LoginID: login.ID, SessionVersion: login.SessionVersion, Scope: scope, Path: path, BodySHA256: sum(raw), CertificateSHA256: sum(s.leaf.Raw), Nonce: nonce, IssuedMillis: now.UnixMilli(), ExpiresMillis: until.UnixMilli()}
	d, e := claimDigest(c)
	if e != nil {
		return nil, e
	}
	sig, e := ecdsa.SignASN1(rand.Reader, s.key, d[:])
	if e != nil {
		return nil, ErrInvalid
	}
	defer clear(sig)
	p, e := json.Marshal(envelope{Claim: c, Body: raw, Signature: sig})
	if e != nil || len(p) > MaxBody {
		clear(p)
		return nil, ErrInvalid
	}
	return p, nil
}

type Verifier struct {
	issuer  *x509.Certificate
	binding string
	role    model.PublicationRole
}

func (*Verifier) String() string   { return "[private publication verifier]" }
func (*Verifier) GoString() string { return "[private publication verifier]" }
func caPin(c *x509.Certificate) (*x509.Certificate, error) {
	if c == nil || len(c.Raw) == 0 {
		return nil, ErrInvalid
	}
	v, e := x509.ParseCertificate(bytes.Clone(c.Raw))
	if e != nil || !v.BasicConstraintsValid || !v.IsCA || v.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, ErrInvalid
	}
	return v, nil
}

// The approver and status publisher have distinct trust domains. Explicitly
// require disjoint public keys from the other publication role, management,
// controller, one-shot, transfer and interactive workload issuers.
func NewVerifier(binding string, role model.PublicationRole, issuer, opposite, management, controller, oneShot, transfer, interactive *x509.Certificate) (*Verifier, error) {
	if !model.ValidExecutionBinding(binding) || !validRole(role) {
		return nil, ErrInvalid
	}
	pin, e := caPin(issuer)
	if e != nil {
		return nil, e
	}
	for _, c := range []*x509.Certificate{opposite, management, controller, oneShot, transfer, interactive} {
		other, e := caPin(c)
		if e != nil || bytes.Equal(pin.RawSubjectPublicKeyInfo, other.RawSubjectPublicKeyInfo) {
			return nil, ErrInvalid
		}
	}
	return &Verifier{issuer: pin, binding: binding, role: role}, nil
}
func (v *Verifier) Role() model.PublicationRole {
	if v == nil {
		return ""
	}
	return v.role
}
func (v *Verifier) peer(r *http.Request, now time.Time) (*x509.Certificate, error) {
	if v == nil || v.issuer == nil || r == nil || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil, ErrDenied
	}
	leaf := r.TLS.PeerCertificates[0]
	if !validLeaf(leaf, v.binding, v.role, now) || now.Before(v.issuer.NotBefore) || !now.Before(v.issuer.NotAfter) || leaf.CheckSignatureFrom(v.issuer) != nil {
		return nil, ErrDenied
	}
	for _, chain := range r.TLS.VerifiedChains {
		if len(chain) == 2 && bytes.Equal(chain[0].Raw, leaf.Raw) && bytes.Equal(chain[1].Raw, v.issuer.Raw) {
			return leaf, nil
		}
	}
	return nil, ErrDenied
}

// Verified is nonconstructible outside this package; it is an expiring,
// purpose-bound exact request, not a generic owner or publisher capability.
type Verified struct {
	c                   claim
	certFrom, certUntil time.Time
}

func (Verified) String() string                { return "[verified private publication operation]" }
func (Verified) GoString() string              { return "[verified private publication operation]" }
func (v Verified) Scope() Scope                { return v.c.Scope }
func (v Verified) LoginID() uuid.UUID          { return v.c.LoginID }
func (v Verified) SessionVersion() uint64      { return v.c.SessionVersion }
func (v Verified) Path() string                { return v.c.Path }
func (v Verified) Role() model.PublicationRole { return v.c.Role }
func (v Verified) ExpiresAt() time.Time        { return time.UnixMilli(v.c.ExpiresMillis) }
func (v Verified) CurrentAt(now time.Time) bool {
	return v.c.Scope.Valid() && v.c.LoginID != uuid.Nil && v.c.Nonce != uuid.Nil && model.ValidExecutionBinding(v.c.Installation) && ValidPath(v.c.Role, v.c.Path) &&
		v.c.IssuedMillis > 0 && v.c.ExpiresMillis > v.c.IssuedMillis && v.c.ExpiresMillis-v.c.IssuedMillis <= Lifetime.Milliseconds() &&
		v.c.IssuedMillis <= now.Add(2*time.Second).UnixMilli() && v.c.ExpiresMillis > now.UnixMilli() && v.c.ExpiresMillis <= v.certUntil.UnixMilli() && !now.Before(v.certFrom) && now.Before(v.certUntil)
}
func (v *Verifier) Verify(r *http.Request) (Verified, any, error) {
	var zero Verified
	now := time.Now()
	leaf, e := v.peer(r, now)
	if e != nil {
		return zero, nil, e
	}
	if r.Method != http.MethodPost || r.URL == nil || r.URL.Scheme != "" || r.URL.Host != "" || r.URL.Opaque != "" || r.URL.User != nil || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" || !ValidPath(v.role, r.URL.Path) ||
		len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 ||
		len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 ||
		len(r.TransferEncoding) != 0 || r.ContentLength < 2 || r.ContentLength > MaxBody || r.Body == nil {
		return zero, nil, ErrInvalid
	}
	var env envelope
	if e = DecodeCanonical(r.Body, &env); e != nil {
		return zero, nil, e
	}
	defer clear(env.Body)
	defer clear(env.Signature)
	c := env.Claim
	from, until := leaf.NotBefore, leaf.NotAfter
	if v.issuer.NotBefore.After(from) {
		from = v.issuer.NotBefore
	}
	if v.issuer.NotAfter.Before(until) {
		until = v.issuer.NotAfter
	}
	verified := Verified{c: c, certFrom: from, certUntil: until}
	if !verified.CurrentAt(now) || c.Installation != v.binding || c.Role != v.role || c.Path != r.URL.Path || c.CertificateSHA256 != sum(leaf.Raw) || c.BodySHA256 != sum(env.Body) || len(env.Signature) == 0 || len(env.Signature) > 80 {
		return zero, nil, ErrDenied
	}
	d, e := claimDigest(c)
	if e != nil || !ecdsa.VerifyASN1(leaf.PublicKey.(*ecdsa.PublicKey), d[:], env.Signature) {
		return zero, nil, ErrDenied
	}
	body, e := DecodeOperation(c.Role, c.Path, env.Body)
	if e != nil {
		return zero, nil, e
	}
	return verified, body, nil
}
