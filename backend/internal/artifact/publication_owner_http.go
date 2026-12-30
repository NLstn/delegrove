package artifact

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/publicationwire"
	"gorm.io/gorm"
)

// NewPrivatePublicationOwnerHandler requires an independently checked
// publication database role and purpose-separated mTLS verifier. It may
// only be mounted on its dedicated private listener, not on the browser,
// ordinary management or workload listener. No handler dispatches provider
// writes; approval only records a short-lived, login-bound owner decision.
func NewPrivatePublicationOwnerHandler(store *PublicationStore, verifier *publicationwire.Verifier) (http.Handler, error) {
	if store == nil || store.results == nil || verifier == nil || (store.role != model.PublicationApprover && store.role != model.PublicationPublisher) || store.role != verifier.Role() {
		return nil, ErrArtifactUnavailable
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		proof, body, e := verifier.Verify(r)
		if e != nil {
			if errors.Is(e, publicationwire.ErrDenied) {
				publicationFailure(w, 403, "denied")
			} else {
				publicationFailure(w, 400, "invalid")
			}
			return
		}
		if proof.Role() != store.role || !proof.CurrentAt(time.Now()) {
			publicationFailure(w, 403, "denied")
			return
		}
		deadline := time.Now().Add(90 * time.Second)
		if proof.ExpiresAt().Before(deadline) {
			deadline = proof.ExpiresAt()
		}
		ctx, stop := context.WithDeadline(r.Context(), deadline)
		defer stop()
		scope := proof.Scope()
		owner := scope.OwnerScope()
		ctx = withPublicationLogin(ctx, publicationLogin{scope: owner, id: proof.LoginID(), version: proof.SessionVersion(), until: proof.ExpiresAt()})
		var out any
		switch proof.Path() {
		case publicationwire.ReviewPath:
			out, e = store.ReviewForOwner(ctx, owner, scope.ExecutionID)
		case publicationwire.ApprovePath:
			p, ok := body.(publicationwire.ApprovalRequest)
			if !ok || !p.Valid() {
				publicationFailure(w, 400, "invalid")
				return
			}
			out, e = store.ApproveForOwner(ctx, owner, scope.ExecutionID, p.RequestID, p.ReviewDigest)
		case publicationwire.StatusPath:
			out, e = store.Status(ctx, owner, scope.ExecutionID)
		case publicationwire.InspectPath:
			out, e = store.InspectIncomplete(ctx, owner, scope.ExecutionID)
		default:
			publicationFailure(w, 400, "invalid")
			return
		}
		if e != nil {
			switch {
			case errors.Is(e, ErrArtifactDenied):
				publicationFailure(w, 403, "denied")
			case errors.Is(e, ErrPublicationClaimed):
				publicationFailure(w, 409, "conflict")
			default:
				publicationFailure(w, 503, "unavailable")
			}
			return
		}
		// Check the signed request and current login again before returning
		// the result. A connection lost after a durable approval is not new
		// authority; repeating the exact request never extends its expiry.
		if ctx.Err() != nil || !proof.CurrentAt(time.Now()) || out == nil || store.results.tx(ctx, owner, func(_ *gorm.DB) error { return nil }) != nil {
			publicationFailure(w, 403, "denied")
			return
		}
		publicationJSON(w, 200, out)
	}), nil
}

type publicationProblem struct {
	Code string `json:"code"`
}

func publicationFailure(w http.ResponseWriter, status int, code string) {
	publicationJSON(w, status, publicationProblem{code})
}
func publicationJSON(w http.ResponseWriter, status int, v any) {
	raw, e := json.Marshal(v)
	if e != nil || len(raw) > publicationwire.MaxBody {
		clear(raw)
		raw = []byte(`{"code":"unavailable"}`)
		status = 503
	}
	defer clear(raw)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}
