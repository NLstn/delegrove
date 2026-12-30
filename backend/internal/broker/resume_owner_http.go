package broker

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/managementwire"
)

// newActivatedResumeOwnerHandler is an unmounted private counterpart to
// the ordinary owner protocol. It accepts only actual signed current
// management mTLS attestations for typed owner operations; workload
// identities and unqualified/mixed histories cannot choose this mode.
// Other operations stay unavailable until their restore paths are qualified.
func (b *Broker) newActivatedResumeOwnerHandler(role string, verifier *wire.Verifier, keys *resumeStageKeys) (http.Handler, error) {
	if b == nil || b.github == nil || verifier == nil || keys == nil || keys.runtime == nil || keys.native == nil || keys.workspace == nil || CheckManagementLoginRole(b.db, role) != nil {
		return nil, ErrInvalid
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		proof, body, e := verifier.Verify(r)
		if e != nil {
			if errors.Is(e, wire.ErrDenied) {
				managementFailure(w, 403, "denied")
			} else {
				managementFailure(w, 400, "invalid")
			}
			return
		}
		deadline := minTime(time.Now().Add(privateManagementRequestTime), proof.ExpiresAt())
		ctx, cancel := context.WithDeadline(r.Context(), deadline)
		defer cancel()
		owner := managementOwnerProof(proof, r.URL.Path)
		var out any
		switch r.URL.Path {
		case wire.ReplayPath:
			p := body.(wire.ReplayRequest)
			var page interactive.ReplayPage
			page, e = b.replayActivatedResumeOwner(ctx, keys, owner, p.After)
			if e == nil {
				out, e = wire.ProjectReplay(page, p.After)
			}
		case wire.MessagePath:
			p := body.(wire.MessageRequest)
			var status interactive.MessageStatus
			status, e = b.admitActivatedResumeOwnerMessage(ctx, keys, owner, p.ID, p.Text)
			if e == nil {
				out = wire.ProjectMessage(status)
			}
		case wire.MessageStatusPath:
			p := body.(wire.IDRequest)
			var status interactive.MessageStatus
			status, e = b.readActivatedResumeOwnerMessageStatus(ctx, keys, owner, p.ID)
			if e == nil {
				out = wire.ProjectMessage(status)
			}
		case wire.PendingPermissionsPath:
			var views []interactive.PermissionView
			views, e = b.pendingActivatedResumePermissions(ctx, keys, owner)
			if e == nil {
				out = wire.ProjectPending(views)
			}
		case wire.ReadPermissionPath:
			p := body.(wire.IDRequest)
			var view interactive.PermissionView
			view, e = b.readActivatedResumePermission(ctx, keys, owner, p.ID)
			if e == nil {
				out = wire.ProjectPermission(view)
			}
		case wire.DecidePermissionPath:
			p := body.(wire.DecisionRequest)
			var status interactive.MessageStatus
			status, e = b.decideActivatedResumePermission(ctx, keys, owner, p.PermissionID, p.ID, p.Decision)
			if e == nil {
				out = wire.ProjectMessage(status)
			}
		case wire.FinishStatusPath:
			var status *interactive.FinishStatus
			status, e = b.readActivatedResumeOwnerFinish(ctx, keys, owner)
			if e == nil {
				response := wire.FinishResponse{}
				if status != nil {
					projected := wire.ProjectFinish(*status)
					response.Status = &projected
				}
				out = response
			}
		case wire.FinishPath:
			p := body.(wire.FinishRequest)
			var status interactive.FinishStatus
			status, e = b.requestActivatedResumeOwnerFinish(ctx, keys, owner, p.ReadyID, p.ID)
			if e == nil {
				out = wire.ProjectFinish(status)
			}
		default:
			e = interactive.ErrDenied
		}
		if e != nil {
			switch {
			case errors.Is(e, interactive.ErrDenied), errors.Is(e, ErrDenied):
				managementFailure(w, 403, "denied")
			case errors.Is(e, interactive.ErrConflict):
				managementFailure(w, 409, "conflict")
			case errors.Is(e, interactive.ErrAmbiguous):
				managementFailure(w, 409, "ambiguous")
			case errors.Is(e, interactive.ErrCapacity):
				managementFailure(w, 429, "capacity")
			default:
				managementFailure(w, 503, "unavailable")
			}
			return
		}
		if ctx.Err() != nil || out == nil || !proof.CurrentAt(time.Now()) {
			managementFailure(w, 403, "denied")
			return
		}
		managementJSON(w, 200, out)
	}), nil
}
