package broker

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/workspace"
)

const workspaceObserveResultPath = "/internal/workspaces/observe-result"
const workspaceFinishResultPath = "/internal/workspaces/finish-result"
const workspaceObserveSuspendPath = "/internal/workspaces/observe-suspension"
const workspaceFinishSuspendPath = "/internal/workspaces/finish-suspension"

type workspaceResultRequest struct {
	ExecutionID uuid.UUID `json:"execution_id"`
	SessionID   uuid.UUID `json:"session_id"`
	Fence       int64     `json:"fence"`
}

// WorkspaceResultControllerHandler runs on the trusted controller-only
// listener, not on the phase, workload or public listeners. It owns private
// artifact DB access; the worker gets only an empty acknowledgement. Pin the
// dedicated controller issuer even if the TLS listener trusts additional CAs.
func WorkspaceResultControllerHandler(issuer *x509.Certificate, store *artifact.ResultStore) (http.Handler, error) {
	return workspaceResultControllerHandler(issuer, store, nil)
}
func workspaceResultControllerHandler(issuer *x509.Certificate, store *artifact.ResultStore, suspension *suspensionSettlement) (http.Handler, error) {
	if issuer == nil || !issuer.IsCA || issuer.KeyUsage&x509.KeyUsageCertSign == 0 || len(issuer.Raw) == 0 || store == nil {
		return nil, ErrInvalid
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		proof, e := verifiedPinnedWorkspaceController(r, issuer)
		if e != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.IsAbs() || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Authorization")) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		suspend := r.URL.Path == workspaceObserveSuspendPath || r.URL.Path == workspaceFinishSuspendPath
		finish := r.URL.Path == workspaceFinishResultPath || r.URL.Path == workspaceFinishSuspendPath
		if r.Method != http.MethodPost || (suspend && suspension == nil) || (!suspend && !finish && r.URL.Path != workspaceObserveResultPath) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if e != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
		dec.DisallowUnknownFields()
		var request workspaceResultRequest
		if dec.Decode(&request) != nil || dec.Decode(new(any)) != io.EOF || request.ExecutionID == uuid.Nil || request.SessionID == uuid.Nil || request.Fence < 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		timeout := 10 * time.Second
		if suspend {
			timeout = 2 * time.Minute
		}
		ctx, cancel := context.WithDeadline(r.Context(), minTime(time.Now().Add(timeout), proof.expiresAt))
		defer cancel()
		ref := workspace.Ref{ExecutionID: request.ExecutionID, SessionID: request.SessionID, HolderID: proof.holder, Fence: request.Fence, Binding: proof.binding}
		if suspend {
			if finish {
				e = suspension.Finish(ctx, ref)
			} else {
				e = suspension.Observe(ctx, ref)
			}
		} else if finish {
			e = store.FinishWorkspace(ctx, ref)
		} else {
			e = store.ObserveWorkspaceResult(ctx, ref)
		}
		if e != nil {
			if suspend && !errors.Is(e, workspace.ErrSuspensionAccessRevoked) && !errors.Is(e, workspace.ErrSuspensionCandidateInvalid) && !errors.Is(e, ErrDenied) {
				w.WriteHeader(http.StatusServiceUnavailable)
			} else {
				w.WriteHeader(http.StatusForbidden)
			}
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}), nil
}

func verifiedPinnedWorkspaceController(r *http.Request, issuer *x509.Certificate) (controllerProof, error) {
	proof, e := verifiedController(r)
	if e != nil || issuer == nil || !time.Now().Before(proof.expiresAt) {
		return controllerProof{}, ErrDenied
	}
	leaf := r.TLS.PeerCertificates[0]
	if leaf.IsCA || leaf.CheckSignatureFrom(issuer) != nil {
		return controllerProof{}, ErrDenied
	}
	for _, chain := range r.TLS.VerifiedChains {
		if len(chain) >= 2 && bytes.Equal(leaf.Raw, chain[0].Raw) && bytes.Equal(chain[1].Raw, issuer.Raw) {
			return proof, nil
		}
	}
	return controllerProof{}, ErrDenied
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// The worker sends only its fenced execution identity and receives no
// source bytes, candidate digest, patch or reusable credentials. Holder and
// installation identifiers are derived from the controller TLS leaf.
func (c *ControllerClient) workspaceResult(ctx context.Context, path string, ref workspace.Ref) error {
	if c == nil || ref.ExecutionID == uuid.Nil || ref.SessionID == uuid.Nil || ref.Fence < 1 {
		return ErrInvalid
	}
	body, e := json.Marshal(workspaceResultRequest{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, Fence: ref.Fence})
	if e != nil {
		return ErrInvalid
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, c.origin+path, bytes.NewReader(body))
	if e != nil {
		return ErrInvalid
	}
	req.Header.Set("Content-Type", "application/json")
	res, e := c.http.Do(req)
	if e != nil {
		return ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		return ErrDenied
	}
	if res.StatusCode != http.StatusNoContent {
		return ErrUnavailable
	}
	var one [1]byte
	n, e := io.ReadFull(res.Body, one[:])
	if n != 0 || e != io.EOF {
		return ErrUnavailable
	}
	return nil
}

func (c *ControllerClient) ObserveWorkspaceResult(ctx context.Context, ref workspace.Ref) error {
	return c.workspaceResult(ctx, workspaceObserveResultPath, ref)
}
func (c *ControllerClient) FinishWorkspace(ctx context.Context, ref workspace.Ref) error {
	return c.workspaceResult(ctx, workspaceFinishResultPath, ref)
}

func (c *ControllerClient) ObserveWorkspaceSuspension(ctx context.Context, ref workspace.Ref) error {
	return c.workspaceResult(ctx, workspaceObserveSuspendPath, ref)
}
func (c *ControllerClient) FinishWorkspaceSuspension(ctx context.Context, ref workspace.Ref) error {
	return c.workspaceResult(ctx, workspaceFinishSuspendPath, ref)
}
