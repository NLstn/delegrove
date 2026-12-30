package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/publicationwire"
	"gorm.io/gorm"
)

// PublicationHandler is disabled unless both independent private clients
// are configured. It is not mounted by the default server. Browser identity
// and effective team are derived only from Tasks and the current cookie;
// no provider token, repository, branch or user identity is accepted.
func (s *Service) PublicationHandler(approver, status *artifact.PublicationOwnerClient) http.Handler {
	if approver == nil || status == nil || approver.Role() != model.PublicationApprover || status.Role() != model.PublicationPublisher {
		return s.Tasks(http.NotFoundHandler())
	}
	mux := http.NewServeMux()
	for _, x := range []struct{ pattern, path string }{
		{"GET /artifacts/{execution}/publication", publicationwire.ReviewPath},
		{"POST /artifacts/{execution}/publication/approve", publicationwire.ApprovePath},
		{"GET /artifacts/{execution}/publication/status", publicationwire.StatusPath},
		{"GET /artifacts/{execution}/publication/inspect", publicationwire.InspectPath},
	} {
		mux.HandleFunc(x.pattern, func(w http.ResponseWriter, r *http.Request) { s.handlePublicationOwner(w, r, approver, status, x.path) })
	}
	return s.Tasks(mux)
}
func (s *Service) publicationTarget(ctx context.Context, id uuid.UUID) (publicationwire.Scope, error) {
	var out publicationwire.Scope
	scope, ok := model.RequestScope(ctx)
	if !ok || !scope.Valid() || scope.Local() || id == uuid.Nil {
		return out, artifact.ErrArtifactDenied
	}
	e := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if scope.CheckMembership(tx, true) != nil {
			return artifact.ErrArtifactDenied
		}
		var x model.Execution
		if e := scope.Rows(tx).Select("id", "session_id", "status", "started_at", "finished_at").Take(&x, "id=?", id).Error; e != nil || x.StartedAt == nil || x.FinishedAt == nil || x.FinishedAt.Before(*x.StartedAt) || (x.Status != model.Succeeded && x.Status != model.Failed) {
			return artifact.ErrArtifactDenied
		}
		var session model.Session
		if e := scope.Rows(tx).Select("id", "status", "runner_mode").Take(&session, "id=?", x.SessionID).Error; e != nil || session.Status != x.Status || session.RunnerMode != "shared" {
			return artifact.ErrArtifactDenied
		}
		return nil
	})
	if e != nil {
		return out, artifact.ErrArtifactDenied
	}
	return publicationwire.Scope{OwnerID: scope.Owner, TeamID: scope.Team, ExecutionID: id}, nil
}

func (s *Service) handlePublicationOwner(w http.ResponseWriter, r *http.Request, approver, status *artifact.PublicationOwnerClient, path string) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.RawPath != "" || r.URL.ForceQuery || r.URL.RawQuery != "" || len(r.Header.Values("Content-Encoding")) != 0 || (r.Method == http.MethodGet && (r.ContentLength != 0 || len(r.TransferEncoding) != 0)) {
		browserPublicationFailure(w, 400, "invalid")
		return
	}
	id, e := parseCanonicalID(r.PathValue("execution"))
	if e != nil {
		browserPublicationFailure(w, 400, "invalid")
		return
	}
	var confirmation publicationwire.ApprovalRequest
	if path == publicationwire.ApprovePath {
		// Explicit draft-only confirmation and the exact reviewed digest.
		// Bound normal browser JSON before using the shared duplicate-key
		// rejecting string-object parser (whitespace and field order allowed).
		r.Body = http.MaxBytesReader(w, r.Body, publicationwire.MaxBody)
		fields, e := browserObject(w, r, "requestId", "reviewDigest", "confirmation")
		if e != nil {
			browserPublicationFailure(w, 400, "invalid")
			return
		}
		rawID, e1 := stringField(fields, "requestId")
		digest, e2 := stringField(fields, "reviewDigest")
		confirm, e3 := stringField(fields, "confirmation")
		request, e4 := parseCanonicalID(rawID)
		confirmation = publicationwire.ApprovalRequest{RequestID: request, ReviewDigest: digest}
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil || confirm != "create-draft-pr" || !confirmation.Valid() {
			browserPublicationFailure(w, 400, "invalid")
			return
		}
	}
	login, e := s.CurrentManagementLogin(r)
	if e != nil {
		browserPublicationFailure(w, 401, "sign-in-required")
		return
	}
	target, e := s.publicationTarget(r.Context(), id)
	if e != nil {
		browserPublicationFailure(w, 404, "denied")
		return
	}
	ctx, stop := context.WithTimeout(r.Context(), 90*time.Second)
	defer stop()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(95 * time.Second))
	var out any
	switch path {
	case publicationwire.ReviewPath:
		out, e = approver.Review(ctx, login, target)
	case publicationwire.ApprovePath:
		out, e = approver.Approve(ctx, login, target, confirmation.RequestID, confirmation.ReviewDigest)
	case publicationwire.StatusPath:
		out, e = status.Status(ctx, login, target)
	case publicationwire.InspectPath:
		out, e = status.Inspect(ctx, login, target)
	default:
		browserPublicationFailure(w, 400, "invalid")
		return
	}
	// The owner cannot receive any result after logout, suspension, or
	// target change even if the private service returned a response.
	current, err := s.CurrentManagementLogin(r.WithContext(ctx))
	if err != nil || current.ID != login.ID || current.UserID != login.UserID || current.SessionVersion != login.SessionVersion {
		browserPublicationFailure(w, 401, "sign-in-required")
		return
	}
	currentScope, err := s.publicationTarget(ctx, id)
	if err != nil || currentScope != target || ctx.Err() != nil {
		browserPublicationFailure(w, 404, "denied")
		return
	}
	if e != nil {
		switch {
		case errors.Is(e, artifact.ErrArtifactDenied):
			browserPublicationFailure(w, 404, "denied")
		case errors.Is(e, artifact.ErrPublicationClaimed):
			browserPublicationFailure(w, 409, "conflict")
		default:
			browserPublicationFailure(w, 503, "unavailable")
		}
		return
	}
	if out == nil {
		browserPublicationFailure(w, 503, "unavailable")
		return
	}
	raw, e := json.Marshal(out)
	defer clear(raw)
	if e != nil || len(raw) > publicationwire.MaxBody {
		browserPublicationFailure(w, 503, "unavailable")
		return
	}
	w.WriteHeader(200)
	_, _ = w.Write(raw)
}
func browserPublicationFailure(w http.ResponseWriter, status int, code string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Code string `json:"code"`
	}{code})
}
