package broker

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"github.com/nlstn/delegrove/backend/internal/workspace"
)

const privateInteractiveIssuePath = "/internal/workspaces/issue-interactive-v1"

type interactiveWorkloadAuthority struct {
	verifier   *interactiveWorkloadVerifier
	controller *x509.Certificate
	key        *ecdsa.PrivateKey
}

func newInteractiveWorkloadAuthority(issuer, controller, oneShot, transfer *x509.Certificate, key *ecdsa.PrivateKey, binding string) (*interactiveWorkloadAuthority, error) {
	v, e := newInteractiveWorkloadVerifier(issuer, controller, oneShot, binding)
	if e != nil || key == nil || key.Curve != elliptic.P256() || !key.PublicKey.Equal(v.issuer.PublicKey) || transfer == nil || len(transfer.Raw) == 0 {
		return nil, ErrInvalid
	}
	phase, e := x509.ParseCertificate(bytes.Clone(transfer.Raw))
	if e != nil || !phase.IsCA || phase.KeyUsage&x509.KeyUsageCertSign == 0 || bytes.Equal(phase.RawSubjectPublicKeyInfo, v.issuer.RawSubjectPublicKeyInfo) {
		return nil, ErrInvalid
	}
	control, e := x509.ParseCertificate(bytes.Clone(controller.Raw))
	if e != nil {
		return nil, ErrInvalid
	}
	return &interactiveWorkloadAuthority{v, control, key}, nil
}

type interactiveIssueRequest struct {
	ExecutionID uuid.UUID `json:"executionId"`
	SessionID   uuid.UUID `json:"sessionId"`
	Fence       int64     `json:"fence"`
	PodID       uuid.UUID `json:"podId"`
	CSR         []byte    `json:"csr"`
}
type interactiveIssueResponse struct {
	Certificate     []byte    `json:"certificate"`
	Issuer          []byte    `json:"issuer"`
	Generation      uuid.UUID `json:"generation"`
	ExpiresMillis   int64     `json:"expiresMillis"`
	LocalCapability string    `json:"localCapability"`
	NativePassword  string    `json:"nativePassword"`
	Bearer          string    `json:"bearer"`
}

func (interactiveIssueResponse) String() string   { return "[private interactive issuance]" }
func (interactiveIssueResponse) GoString() string { return "[private interactive issuance]" }

func (a *interactiveWorkloadAuthority) issue(ctx context.Context, j *workspace.Journal, keys *runtimegrant.RuntimeCapabilityKeyring, proof controllerProof, req interactiveIssueRequest, authorizeModel workspace.InteractiveModelAuthorizer) (interactiveIssueResponse, error) {
	return a.issueWith(ctx, j, keys, proof, req, func(ref workspace.Ref, id workspace.PhaseIdentity, limit time.Time, sign workspace.InteractiveCertificateSigner) (runtimegrant.RuntimeGrantPin, runtimegrant.RuntimeGrantSecrets, error) {
		pin, secrets, e := j.IssueInteractiveCredential(ctx, ref, id, keys, limit, authorizeModel, sign)
		if e != nil || j.VerifyIssuedInteractiveGrant(ctx, ref, pin, authorizeModel) != nil {
			return runtimegrant.RuntimeGrantPin{}, runtimegrant.RuntimeGrantSecrets{}, ErrDenied
		}
		return pin, secrets, nil
	})
}

type interactiveIssuanceFlow func(workspace.Ref, workspace.PhaseIdentity, time.Time, workspace.InteractiveCertificateSigner) (runtimegrant.RuntimeGrantPin, runtimegrant.RuntimeGrantSecrets, error)

// Common CSR and local leaf construction only. Each separate authenticated
// controller route must supply its own exact guarded issuance/delivery flow.
func (a *interactiveWorkloadAuthority) issueWith(ctx context.Context, j *workspace.Journal, keys *runtimegrant.RuntimeCapabilityKeyring, proof controllerProof, req interactiveIssueRequest, flow interactiveIssuanceFlow) (interactiveIssueResponse, error) {
	var out interactiveIssueResponse
	if flow == nil || a == nil || j == nil || keys == nil || req.ExecutionID == uuid.Nil || req.SessionID == uuid.Nil || req.Fence < 1 || req.PodID == uuid.Nil || len(req.CSR) == 0 || len(req.CSR) > 4096 ||
		proof.binding != a.verifier.binding || proof.holder == uuid.Nil || !time.Now().Before(proof.expiresAt) {
		return out, ErrDenied
	}
	csr, e := x509.ParseCertificateRequest(req.CSR)
	if e != nil || csr.CheckSignature() != nil || len(csr.Extensions) != 0 || len(csr.Attributes) != 0 || len(csr.Subject.Names) != 0 {
		return out, ErrInvalid
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return out, ErrInvalid
	}
	ref := workspace.Ref{ExecutionID: req.ExecutionID, SessionID: req.SessionID, HolderID: proof.holder, Fence: req.Fence, Binding: proof.binding}
	allocation, rows, e := j.Inspect(ctx, ref)
	if e != nil {
		return out, ErrDenied
	}
	var id workspace.PhaseIdentity
	for _, p := range rows {
		if p.Phase == workspace.Agent && p.PodUID == req.PodID.String() {
			id = workspace.PhaseIdentity{ExecutionID: allocation.ExecutionID, Binding: allocation.Binding, LaunchFence: allocation.LaunchFence, NamespaceUID: allocation.NamespaceUID, ClaimUID: allocation.ClaimUID, PVUID: allocation.PVUID, VolumeDigest: allocation.VolumeDigest, Phase: p.Phase, Name: p.PodName, PlanDigest: p.PlanDigest, PodUID: p.PodUID}
			break
		}
	}
	// The independently restricted coordinator owns the durable request.
	// The signer may record only the issued leaf and grant evidence.
	if id.ExecutionID != req.ExecutionID {
		return out, ErrDenied
	}
	limit := minTime(proof.expiresAt, a.verifier.issuer.NotAfter)
	var der []byte
	pin, secrets, e := flow(ref, id, limit, func(b runtimegrant.RuntimeBinding, now, expires time.Time) (string, error) {
		ca := a.verifier.issuer
		if now.Before(ca.NotBefore) || !now.Before(ca.NotAfter) || !now.Before(proof.expiresAt) {
			return "", ErrDenied
		}
		uri, e := url.Parse("spiffe://delegrove/installation/" + strings.TrimPrefix(b.Installation, "sha256:") + "/pod/" + b.PodID.String() + "/execution/" + b.Scope.ExecutionID.String() + "/interactive/v1")
		if e != nil {
			return "", ErrDenied
		}
		serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if e != nil || serial.Sign() == 0 {
			return "", ErrUnavailable
		}
		leaf := &x509.Certificate{SerialNumber: serial, NotBefore: now.Add(-time.Minute), NotAfter: expires, URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
		der, e = x509.CreateCertificate(rand.Reader, leaf, ca, pub, a.key)
		if e != nil {
			return "", ErrUnavailable
		}
		digest := sha256.Sum256(der)
		return hex.EncodeToString(digest[:]), nil
	})
	digest := sha256.Sum256(der)
	if e != nil || len(der) == 0 || !pin.Live(time.Now()) || ctx.Err() != nil ||
		pin.Binding.Scope.ExecutionID != req.ExecutionID || pin.Binding.Scope.SessionID != req.SessionID || pin.Binding.Scope.Fence != req.Fence ||
		pin.Binding.HolderID != proof.holder || pin.Binding.Installation != proof.binding || pin.Binding.PodID != req.PodID ||
		pin.Binding.PhasePlanDigest != id.PlanDigest || pin.Binding.CertificateDigest != hex.EncodeToString(digest[:]) || pin.ExpiresMillis > limit.UnixMilli() {
		clear(der)
		return out, ErrDenied
	}
	return interactiveIssueResponse{der, bytes.Clone(a.verifier.issuer.Raw), pin.Generation, pin.ExpiresMillis, secrets.LocalCapability, secrets.ServerPassword, secrets.InteractiveBearer}, nil
}

// Separate not-mounted private controller endpoint. The leaf determines
// the holder/installation; the durable phase determines exact Pod identity.
// No browser, ordinary inference or transfer listener owns this key.
func (a *interactiveWorkloadAuthority) handler(b *Broker, connection string, keys *runtimegrant.RuntimeCapabilityKeyring) (http.Handler, error) {
	if a == nil || a.verifier == nil || b == nil || keys == nil || !namePattern.MatchString(connection) {
		return nil, ErrInvalid
	}
	j := workspace.New(b.db)
	authorizeModel := b.interactiveModelAuthorizer(connection)
	return a.issueHandler(privateInteractiveIssuePath, func(ctx context.Context, proof controllerProof, req interactiveIssueRequest) (interactiveIssueResponse, error) {
		return a.issue(ctx, j, keys, proof, req, authorizeModel)
	}), nil
}

func (a *interactiveWorkloadAuthority) issueHandler(path string, issue func(context.Context, controllerProof, interactiveIssueRequest) (interactiveIssueResponse, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		proof, e := verifiedPinnedWorkspaceController(r, a.controller)
		if e != nil || proof.binding != a.verifier.binding {
			privateInteractiveFailure(w, 401, "unauthorized")
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != path {
			privateInteractiveFailure(w, 404, "unsupported")
			return
		}
		if r.URL.IsAbs() || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 || len(r.TransferEncoding) != 0 || r.ContentLength < 2 || r.ContentLength > 8192 || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" {
			privateInteractiveFailure(w, 400, "invalid")
			return
		}
		var req interactiveIssueRequest
		if wire.DecodeCanonical(http.MaxBytesReader(w, r.Body, 8192), &req) != nil {
			privateInteractiveFailure(w, 400, "invalid")
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), minTime(time.Now().Add(10*time.Second), proof.expiresAt))
		defer cancel()
		out, e := issue(ctx, proof, req)
		if e != nil {
			privateInteractiveFailure(w, 403, "denied")
			return
		}
		defer clear(out.Certificate)
		privateInteractiveJSON(w, 200, out)
	})
}
