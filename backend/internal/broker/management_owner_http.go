package broker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/managementwire"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
)

const privateManagementRequestTime = 90 * time.Second

// newManagementOwnerHandler is a fixed protocol, intended only for a
// separate private management mTLS listener. It cannot be mounted on the
// native workload listener or use a browser cookie as its authority. There
// is no public management API or installation activation in this function.
func (b *Broker) newManagementOwnerHandler(role string, verifier *wire.Verifier, keys *runtimegrant.RuntimeCapabilityKeyring, eventKeys *interactive.Keyring) (http.Handler, error) {
	if b == nil || b.github == nil || verifier == nil || keys == nil || eventKeys == nil || CheckManagementLoginRole(b.db, role) != nil {
		return nil, ErrInvalid
	}
	journal, e := interactive.NewJournal(b.db, eventKeys)
	if e != nil {
		return nil, ErrInvalid
	}
	return verifiedManagementHandler(verifier, b.ordinaryManagementOperation(journal, keys)), nil
}

type managementOwnerOperation func(context.Context, interactiveOwnerProof, string, any) (any, error)

// Verify the signed typed operation once. The selected operation still
// independently rechecks login, scope and current authorization under its
// own transactional guard. No untrusted body is reparsed for dispatch.
func verifiedManagementHandler(verifier *wire.Verifier, operation managementOwnerOperation) http.Handler {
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
		deadline := time.Now().Add(privateManagementRequestTime)
		if proof.ExpiresAt().Before(deadline) {
			deadline = proof.ExpiresAt()
		}
		ctx, cancel := context.WithDeadline(r.Context(), deadline)
		defer cancel()
		owner := managementOwnerProof(proof, r.URL.Path)
		out, e := operation(ctx, owner, r.URL.Path, body)
		if e != nil {
			var block *wire.ResumeBlock
			if r.URL.Path == wire.ResumePath && errors.As(e, &block) && wire.NewResumeBlock(block.Status(), block.Code()) != nil {
				if ctx.Err() != nil || !proof.CurrentAt(time.Now()) {
					managementFailure(w, 403, "denied")
					return
				}
				managementFailure(w, block.Status(), block.Code())
				return
			}
			switch {
			case errors.Is(e, interactive.ErrDenied):
				managementFailure(w, 403, "denied")
			case errors.Is(e, interactive.ErrConflict):
				managementFailure(w, 409, "conflict")
			case errors.Is(e, interactive.ErrAmbiguous):
				managementFailure(w, 409, "ambiguous")
			case errors.Is(e, interactive.ErrCapacity):
				managementFailure(w, 429, "capacity")
			case errors.Is(e, wire.ErrInvalid):
				managementFailure(w, 400, "invalid")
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
	})
}

func (b *Broker) ordinaryManagementOperation(journal *interactive.Journal, keys *runtimegrant.RuntimeCapabilityKeyring) managementOwnerOperation {
	return func(ctx context.Context, owner interactiveOwnerProof, path string, body any) (any, error) {
		var out any
		var e error
		switch path {
		case wire.ReplayPath:
			p := body.(wire.ReplayRequest)
			var page interactive.ReplayPage
			page, e = b.replayInteractiveOwner(ctx, journal, owner, p.After)
			if e == nil {
				out, e = wire.ProjectReplay(page, p.After)
			}
		case wire.MessagePath:
			p := body.(wire.MessageRequest)
			var v interactive.MessageStatus
			v, e = b.admitInteractiveOwnerMessage(ctx, journal, keys, owner, p.ID, p.Text)
			if e == nil {
				out = wire.ProjectMessage(v)
			}
		case wire.MessageStatusPath:
			p := body.(wire.IDRequest)
			var v interactive.MessageStatus
			v, e = b.ownerMessageStatus(ctx, journal, owner, p.ID)
			if e == nil {
				out = wire.ProjectMessage(v)
			}
		case wire.PendingPermissionsPath:
			var v []interactive.PermissionView
			v, e = b.ownerPendingPermissions(ctx, journal, keys, owner)
			if e == nil {
				out = wire.ProjectPending(v)
			}
		case wire.ReadPermissionPath:
			p := body.(wire.IDRequest)
			var v interactive.PermissionView
			v, e = b.ownerReadPermission(ctx, journal, keys, owner, p.ID)
			if e == nil {
				out = wire.ProjectPermission(v)
			}
		case wire.DecidePermissionPath:
			p := body.(wire.DecisionRequest)
			var v interactive.MessageStatus
			v, e = b.ownerDecidePermission(ctx, journal, keys, owner, p.PermissionID, p.ID, p.Decision)
			if e == nil {
				out = wire.ProjectMessage(v)
			}
		case wire.FinishStatusPath:
			var v *interactive.FinishStatus
			v, e = b.ownerReadFinish(ctx, journal, keys, owner)
			if e == nil {
				response := wire.FinishResponse{}
				if v != nil {
					x := wire.ProjectFinish(*v)
					response.Status = &x
				}
				out = response
			}
		case wire.FinishPath:
			p := body.(wire.FinishRequest)
			var v interactive.FinishStatus
			v, e = b.ownerRequestFinish(ctx, journal, keys, owner, p.ReadyID, p.ID)
			if e == nil {
				out = wire.ProjectFinish(v)
			}
		default:
			e = wire.ErrInvalid
		}
		return out, e
	}
}

func managementFailure(w http.ResponseWriter, status int, code string) {
	managementJSON(w, status, wire.Failure{Code: code})
}
func managementJSON(w http.ResponseWriter, status int, value any) {
	raw, e := json.Marshal(value)
	if e != nil || len(raw) > wire.MaxBody {
		clear(raw)
		raw = []byte(`{"code":"unavailable"}`)
		status = 503
	}
	defer clear(raw)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}
