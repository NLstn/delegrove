package broker

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/workspace"
)

const workspacePhaseIssuePath = "/internal/workspaces/issue-phase"
const phaseCertificateMedia = "application/pkix-cert"

type workspacePhaseRequest struct {
	ExecutionID uuid.UUID `json:"execution_id"`
	SessionID   uuid.UUID `json:"session_id"`
	Fence       int64     `json:"fence"`
	Phase       string    `json:"phase"`
	PodUID      string    `json:"pod_uid"`
	CSR         []byte    `json:"csr"`
}

// WorkspacePhaseIssuerHandler owns the phase signing key on the trusted
// control plane, never the queue worker or agent. The controller's verified
// TLS leaf supplies the holder and installation. The journal derives the
// exact admitted Pod/plan rather than trusting identity metadata from JSON.
func WorkspacePhaseIssuerHandler(issuer *x509.Certificate, authority *workspace.PhaseAuthority, journal *workspace.Journal) (http.Handler, error) {
	if issuer == nil || !issuer.IsCA || issuer.KeyUsage&x509.KeyUsageCertSign == 0 || len(issuer.Raw) == 0 || authority == nil || authority.Verifier() == nil || journal == nil || authority.Verifier().IsIssuer(issuer) {
		return nil, ErrInvalid
	}
	pin, e := x509.ParseCertificate(bytes.Clone(issuer.Raw))
	if e != nil {
		return nil, ErrInvalid
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		proof, e := verifiedPinnedWorkspaceController(r, pin)
		if e != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.IsAbs() || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Authorization")) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != workspacePhaseIssuePath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if e != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		dec.DisallowUnknownFields()
		var request workspacePhaseRequest
		if dec.Decode(&request) != nil || dec.Decode(new(any)) != io.EOF || request.ExecutionID == uuid.Nil || request.SessionID == uuid.Nil || request.Fence < 1 ||
			(request.Phase != workspace.Stage && request.Phase != workspace.Collector) || len(request.PodUID) != 36 || len(request.CSR) == 0 || len(request.CSR) > 4096 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), minTime(time.Now().Add(10*time.Second), proof.expiresAt))
		defer cancel()
		ref := workspace.Ref{ExecutionID: request.ExecutionID, SessionID: request.SessionID, HolderID: proof.holder, Fence: request.Fence, Binding: proof.binding}
		allocation, rows, e := journal.Inspect(ctx, ref)
		if e != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		for _, p := range rows {
			if p.Phase != request.Phase || p.PodUID != request.PodUID {
				continue
			}
			id := workspace.PhaseIdentity{ExecutionID: allocation.ExecutionID, Binding: allocation.Binding, LaunchFence: allocation.LaunchFence, NamespaceUID: allocation.NamespaceUID, ClaimUID: allocation.ClaimUID, PVUID: allocation.PVUID, VolumeDigest: allocation.VolumeDigest, Phase: p.Phase, Name: p.PodName, PlanDigest: p.PlanDigest, PodUID: p.PodUID}
			// Issue rechecks the full current authorization and one-shot
			// receipt transaction, including deadline and gated state.
			cert, e := authority.Issue(ctx, journal, ref, id, request.CSR, proof.expiresAt)
			if e != nil {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", phaseCertificateMedia)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(cert.DER)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}), nil
}

// WorkspacePhaseClient holds only the direct public phase CA pin. The CSR
// private key remains in the coordinator; the returned certificate must
// independently match that CSR and original exact phase identity.
type WorkspacePhaseClient struct {
	controller *ControllerClient
	verifier   *workspace.PhaseVerifier
}

func NewWorkspacePhaseClient(controller *ControllerClient, issuer *x509.Certificate) (*WorkspacePhaseClient, error) {
	v, e := workspace.NewPhaseVerifier(issuer)
	if controller == nil || e != nil {
		return nil, ErrInvalid
	}
	return &WorkspacePhaseClient{controller: controller, verifier: v}, nil
}

func (c *WorkspacePhaseClient) IssueWorkspacePhase(ctx context.Context, ref workspace.Ref, id workspace.PhaseIdentity, csr []byte, deadline time.Time) (workspace.PhaseCertificate, error) {
	var zero workspace.PhaseCertificate
	if c == nil || c.controller == nil || c.verifier == nil || ref.ExecutionID == uuid.Nil || ref.SessionID == uuid.Nil || ref.Fence < 1 ||
		(id.Phase != workspace.Stage && id.Phase != workspace.Collector) || id.ExecutionID != ref.ExecutionID || id.Binding != ref.Binding || id.LaunchFence != ref.Fence || len(id.PodUID) != 36 || len(csr) == 0 || len(csr) > 4096 {
		return zero, ErrInvalid
	}
	body, e := json.Marshal(workspacePhaseRequest{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, Fence: ref.Fence, Phase: id.Phase, PodUID: id.PodUID, CSR: csr})
	if e != nil {
		return zero, ErrInvalid
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, c.controller.origin+workspacePhaseIssuePath, bytes.NewReader(body))
	if e != nil {
		return zero, ErrInvalid
	}
	req.Header.Set("Content-Type", "application/json")
	res, e := c.controller.http.Do(req)
	if e != nil {
		return zero, ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		return zero, ErrDenied
	}
	if res.StatusCode != http.StatusOK || len(res.Header.Values("Content-Type")) != 1 || res.Header.Get("Content-Type") != phaseCertificateMedia || res.Header.Get("Content-Encoding") != "" {
		return zero, ErrUnavailable
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, 8193))
	if e != nil || len(raw) > 8192 {
		return zero, ErrUnavailable
	}
	cert, e := c.verifier.VerifyIssued(ref, id, csr, raw, deadline)
	if e != nil {
		return zero, ErrDenied
	}
	return cert, nil
}
