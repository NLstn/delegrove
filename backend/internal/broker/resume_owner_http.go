package broker

import (
	"context"
	"errors"
	"net/http"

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
	return verifiedManagementHandler(verifier, b.restoredManagementOperation(keys)), nil
}

func (b *Broker) restoredManagementOperation(keys *resumeStageKeys) managementOwnerOperation {
	return func(ctx context.Context, owner interactiveOwnerProof, path string, body any) (any, error) {
		var out any
		var e error
		switch path {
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
		if errors.Is(e, ErrDenied) {
			return nil, interactive.ErrDenied
		}
		return out, e
	}
}
