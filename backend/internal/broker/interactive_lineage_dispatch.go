package broker

import (
	"context"
	"net/http"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/managementwire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

type interactiveLineageRoute uint8

const (
	ordinaryInteractiveRoute interactiveLineageRoute = iota + 1
	restoredInteractiveRoute
	stoppedRestoredOwnerRoute
	finalizedRestoredOwnerRoute
)

// This is routing metadata only, not authorization. Both selected handlers
// must independently authenticate the request and all current source,
// runtime/owner, native-history and policy guards. Never probe one handler
// and use another on denial. A partial or contradictory lineage fails closed.
func interactiveLineageRouteLocked(tx *gorm.DB, grant model.InteractiveRuntimeGrant, retainedRoot bool) (interactiveLineageRoute, error) {
	if tx == nil || grant.ExecutionID == uuid.Nil || grant.SessionID == uuid.Nil || grant.Fence < 1 ||
		grant.Mode != env.WorkspaceInteractiveV1 || !model.ValidExecutionBinding(grant.Installation) {
		return 0, ErrDenied
	}
	scope := model.Scope{Owner: grant.OwnerID, Team: grant.TeamID}
	if scope.Local() || !scope.Valid() || scope.CheckMembership(tx, false) != nil {
		return 0, ErrDenied
	}
	var executions []model.Execution
	if tx.Select("id", "session_id", "owner_id", "team_id").Where("session_id = ?", grant.SessionID).Limit(3).Find(&executions).Error != nil ||
		len(executions) < 1 || len(executions) > 2 {
		return 0, ErrDenied
	}
	ids := map[uuid.UUID]bool{}
	for _, x := range executions {
		if x.ID == uuid.Nil || x.SessionID != grant.SessionID || x.OwnerID == nil || *x.OwnerID != scope.Owner || x.TeamID == nil || *x.TeamID != scope.Team {
			return 0, ErrDenied
		}
		ids[x.ID] = true
	}
	if !ids[grant.ExecutionID] {
		return 0, ErrDenied
	}
	var intents []model.InteractiveResumeIntent
	if tx.Where("session_id = ? OR successor_execution_id = ? OR predecessor_execution_id = ?", grant.SessionID, grant.ExecutionID, grant.ExecutionID).Limit(2).Find(&intents).Error != nil {
		return 0, ErrDenied
	}
	if len(executions) == 1 && len(intents) == 0 {
		return ordinaryInteractiveRoute, nil
	}
	if len(executions) != 2 || len(intents) != 1 {
		return 0, ErrDenied
	}
	intent := intents[0]
	if intent.SessionID != grant.SessionID || intent.OwnerID != scope.Owner || intent.TeamID != scope.Team || intent.Installation != grant.Installation ||
		!ids[intent.PredecessorExecutionID] || !ids[intent.SuccessorExecutionID] || intent.PredecessorExecutionID == intent.SuccessorExecutionID {
		return 0, ErrDenied
	}
	if grant.ExecutionID == intent.SuccessorExecutionID {
		return restoredInteractiveRoute, nil
	}
	// The separate owner protocol may still replay the exact retained root.
	// Its existing historical guard rejects mixed or inconsistent events.
	// A runtime never receives the root handler after reserving a successor.
	if retainedRoot && grant.ExecutionID == intent.PredecessorExecutionID && grant.Fence == intent.PredecessorFence && grant.Generation == intent.GrantGeneration {
		return ordinaryInteractiveRoute, nil
	}
	return 0, ErrDenied
}

func (b *Broker) interactiveRuntimeRoute(ctx context.Context, proof interactiveWorkloadProof) (interactiveLineageRoute, error) {
	if b == nil || proof.executionID == uuid.Nil || proof.podID == uuid.Nil {
		return 0, ErrDenied
	}
	var route interactiveLineageRoute
	e := b.trustedTx(ctx, func(tx *gorm.DB) error {
		var grant model.InteractiveRuntimeGrant
		if tx.Take(&grant, "execution_id = ?", proof.executionID).Error != nil || grant.PodID != proof.podID || grant.Installation != proof.binding ||
			grant.CertificateDigest != proof.certificateDigest || grant.ExpiresMillis != proof.certificateExpiresAt.UnixMilli() {
			return ErrDenied
		}
		var err error
		route, err = interactiveLineageRouteLocked(tx, grant, false)
		return err
	})
	if e != nil {
		return 0, ErrDenied
	}
	return route, nil
}

// Explicit reserved installation composition only. The existing ordinary
// listener remains unchanged. Selection uses the TLS identity and persisted
// exact lineage, not a path, caller flag, bearer, or response from a handler.
func (b *Broker) newResumeCapableInteractiveRuntimeHandler(verifier *interactiveWorkloadVerifier, keys *resumeStageKeys) (http.Handler, error) {
	if keys == nil {
		return nil, ErrInvalid
	}
	rootCommands, e := b.newInteractiveWorkloadHandler(verifier, keys.runtime, keys.native)
	if e != nil {
		return nil, e
	}
	root, e := b.newInteractiveRuntimeHandler(verifier, keys.runtime, rootCommands)
	if e != nil {
		return nil, e
	}
	restored, e := b.newRestoredInteractiveRuntimeHandler(verifier, keys)
	if e != nil {
		return nil, e
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		proof, e := verifier.authenticate(r)
		if e != nil {
			privateInteractiveFailure(w, 401, "unauthorized")
			return
		}
		route, e := b.interactiveRuntimeRoute(r.Context(), proof)
		if e != nil {
			privateInteractiveFailure(w, 403, "denied")
			return
		}
		switch route {
		case ordinaryInteractiveRoute:
			root.ServeHTTP(w, r)
		case restoredInteractiveRoute:
			restored.ServeHTTP(w, r)
		default:
			privateInteractiveFailure(w, 403, "denied")
		}
	}), nil
}

// Owner routing starts from the already verified per-operation management
// identity, never from a workload certificate, bearer or user assertion.
// The current login and matching pinned grant must agree even at selection.
func (b *Broker) interactiveOwnerRoute(ctx context.Context, owner interactiveOwnerProof) (interactiveLineageRoute, error) {
	if b == nil || owner.check == nil {
		return 0, ErrDenied
	}
	var route interactiveLineageRoute
	e := b.trustedTx(ctx, func(tx *gorm.DB) error {
		if owner.check(tx) != nil {
			return ErrDenied
		}
		s := owner.scope
		var grant model.InteractiveRuntimeGrant
		if tx.Take(&grant, "execution_id = ? AND session_id = ? AND fence = ? AND owner_id = ? AND team_id = ?", s.ExecutionID, s.SessionID, s.Fence, s.OwnerID, s.TeamID).Error != nil {
			return ErrDenied
		}
		var err error
		route, err = interactiveLineageRouteLocked(tx, grant, true)
		if err != nil || route != restoredInteractiveRoute {
			return err
		}
		var lease model.WorkerLease
		if tx.Take(&lease, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ?", s.ExecutionID, s.SessionID, s.OwnerID, s.TeamID).Error != nil {
			return ErrDenied
		}
		if lease.Phase == "cleaning" && lease.Result == model.Succeeded {
			route = stoppedRestoredOwnerRoute
		}
		if lease.Phase == "terminal" && lease.Result == model.Succeeded {
			route = finalizedRestoredOwnerRoute
		}
		return nil
	})
	if e != nil {
		return 0, ErrDenied
	}
	return route, nil
}

// Still private and unmounted. The default ordinary installer does not
// select this combined handler. Historical root replay remains subject
// to the original exact single-segment guard; no mutations use an old grant.
func (b *Broker) newResumeCapableManagementOwnerHandler(role string, verifier *managementwire.Verifier, keys *resumeStageKeys, parent string) (http.Handler, error) {
	if b == nil || b.github == nil || parent == "" || verifier == nil || keys == nil || keys.runtime == nil || keys.native == nil || keys.workspace == nil || CheckManagementLoginRole(b.db, role) != nil {
		return nil, ErrInvalid
	}
	journal, e := interactive.NewJournal(b.db, keys.native)
	if e != nil {
		return nil, ErrInvalid
	}
	root, restored := b.ordinaryManagementOperation(journal, keys.runtime), b.restoredManagementOperation(keys)
	stopped, finalized := b.retainedRestoredManagementOperation(keys, false), b.retainedRestoredManagementOperation(keys, true)
	return verifiedManagementHandler(verifier, func(ctx context.Context, owner interactiveOwnerProof, path string, body any) (any, error) {
		// Resume starts from the independently authenticated stopped root,
		// not from the live runtime route. A partly prepared successor may
		// already exist after a lost response; only the keyed exact request
		// can finish admission while the logical session is still suspended.
		if path == managementwire.ResumePath {
			p := body.(managementwire.IDRequest)
			id, e := b.ownerQueueResume(ctx, owner, keys, parent, p.ID)
			if e != nil {
				return nil, e
			}
			return managementwire.ResumeAccepted{ID: p.ID, ExecutionID: id, State: "queued"}, nil
		}
		route, e := b.interactiveOwnerRoute(ctx, owner)
		if e != nil {
			return nil, interactive.ErrDenied
		}
		switch route {
		case ordinaryInteractiveRoute:
			if path == managementwire.SuspendPath {
				p := body.(managementwire.FinishRequest)
				v, e := b.ownerReserveSuspend(ctx, journal, keys.runtime, owner, p.ReadyID, p.ID)
				if e != nil {
					return nil, e
				}
				if v.RequestID != p.ID || v.ReadyID != p.ReadyID {
					return nil, interactive.ErrUnavailable
				}
				return managementwire.SuspendAccepted{ID: p.ID, State: "requested"}, nil
			}
			return root(ctx, owner, path, body)
		case restoredInteractiveRoute:
			return restored(ctx, owner, path, body)
		case stoppedRestoredOwnerRoute:
			return stopped(ctx, owner, path, body)
		case finalizedRestoredOwnerRoute:
			return finalized(ctx, owner, path, body)
		default:
			return nil, interactive.ErrDenied
		}
	}), nil
}
