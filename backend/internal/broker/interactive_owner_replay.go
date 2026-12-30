package broker

import (
	"context"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
)

// Retained replay is read-only. It does not need or recreate live workload
// capabilities, which expire and are destroyed at cleanup. It does require
// the exact originally activated execution, actual source handoff, current
// owner proof, membership, access epoch and exact upstream source rights.
// A later grant/fence cannot silently authorize an older execution's events.
func (b *Broker) interactiveOwnerReplayLocked(tx *gorm.DB, proof interactiveOwnerProof) (interactiveSourceDelivery, error) {
	var out interactiveSourceDelivery
	if b == nil || b.github == nil || proof.check == nil || proof.check(tx) != nil {
		return out, ErrDenied
	}
	return b.interactiveHistoricalSourceLocked(tx, proof.scope)
}

// This common historical source check is not an owner authenticator. Only
// call after independently proving either the current management owner or
// the exact new resume stage credential and keyed predecessor lineage.
func (b *Broker) interactiveHistoricalSourceLocked(tx *gorm.DB, s runtimegrant.Scope) (interactiveSourceDelivery, error) {
	return b.interactiveHistoricalSourceScopeLocked(tx, s, nil)
}

// An activated successor may have legitimate new events. The ordinary
// historical/owner guard cannot ignore mixed events; only this distinct
// path first checks the authenticated current activation, both exact
// scopes and complete sequence ranges under the same lock.
func (b *Broker) interactiveActivatedRootSourceLocked(tx *gorm.DB, old runtimegrant.Scope, keys *interactive.Keyring, live runtimegrant.RuntimeGrantPin, pin model.InteractiveModelPin) (interactiveSourceDelivery, error) {
	var zero interactiveSourceDelivery
	if keys == nil || live.Binding.Scope.SessionID != old.SessionID || live.Binding.Scope.OwnerID != old.OwnerID || live.Binding.Scope.TeamID != old.TeamID {
		return zero, ErrDenied
	}
	lineage, e := keys.InspectActivatedResumeLineageInTransaction(tx, live, pin)
	if e != nil || lineage.PredecessorExecutionID != old.ExecutionID || lineage.ExecutionID != live.Binding.Scope.ExecutionID || lineage.SessionID != old.SessionID {
		return zero, ErrDenied
	}
	return b.interactiveHistoricalSourceScopeLocked(tx, old, &lineage)
}

// Separate stopped successor historical-root verifier. The caller must
// already qualify the current authenticated collector and its approved
// source. Never convert stopped evidence into live runtime authorization.
func (b *Broker) interactiveStoppedRootSourceLocked(tx *gorm.DB, old runtimegrant.Scope, keys *interactive.Keyring, stopped runtimegrant.RuntimeGrantPin, pin model.InteractiveModelPin) (interactiveSourceDelivery, error) {
	var zero interactiveSourceDelivery
	if keys == nil || stopped.Binding.Scope.SessionID != old.SessionID || stopped.Binding.Scope.OwnerID != old.OwnerID || stopped.Binding.Scope.TeamID != old.TeamID {
		return zero, ErrDenied
	}
	lineage, e := keys.InspectStoppedResumeLineageInTransaction(tx, stopped, pin)
	if e != nil || lineage.PredecessorExecutionID != old.ExecutionID || lineage.ExecutionID != stopped.Binding.Scope.ExecutionID || lineage.SessionID != old.SessionID {
		return zero, ErrDenied
	}
	return b.interactiveHistoricalSourceScopeLocked(tx, old, &lineage)
}

func (b *Broker) interactiveHistoricalSourceScopeLocked(tx *gorm.DB, s runtimegrant.Scope, activated *interactive.ActivatedResumeLineage) (interactiveSourceDelivery, error) {
	var out interactiveSourceDelivery
	if b == nil || b.github == nil {
		return out, ErrDenied
	}
	scope := model.Scope{Owner: s.OwnerID, Team: s.TeamID}
	if scope.Local() || !scope.Valid() || s.SessionID == uuid.Nil || s.ExecutionID == uuid.Nil || s.Fence < 1 || scope.CheckMembership(tx, false) != nil {
		return out, ErrDenied
	}
	var g model.InteractiveRuntimeGrant
	if scope.Rows(tx).Take(&g, "execution_id = ? AND session_id = ? AND fence = ?", s.ExecutionID, s.SessionID, s.Fence).Error != nil {
		return out, ErrDenied
	}
	pin := runtimegrant.RuntimeGrantPin{Binding: runtimegrant.RuntimeBinding{
		Scope: s, HolderID: g.HolderID, PodID: g.PodID, Installation: g.Installation, InputDigest: g.InputDigest, PhasePlanDigest: g.PhasePlanDigest, CertificateDigest: g.CertificateDigest, AccessEpoch: g.AccessEpoch, Mode: g.Mode,
	}, Generation: g.Generation, KeyID: g.KeyID, IssuedMillis: g.IssuedMillis, ExpiresMillis: g.ExpiresMillis}
	epoch, err := scope.AccessEpoch(tx)
	if err != nil || !pin.Valid() || epoch != g.AccessEpoch {
		return out, ErrDenied
	}
	var session model.Session
	if scope.Rows(tx).Select("id", "owner_id", "team_id", "status", "runner_mode", "execution_adapter", "execution_binding", "repository_commit", "environment_digest").Take(&session, "id = ?", s.SessionID).Error != nil ||
		session.RunnerMode != "shared" || session.ExecutionAdapter != model.WorkspaceAdapter || session.ExecutionBinding != g.Installation ||
		(session.Status != model.Running && session.Status != model.CancelRequested && session.Status != model.Succeeded && session.Status != model.Suspended && session.Status != model.Cancelled && session.Status != model.Failed) {
		return out, ErrDenied
	}
	var x model.Execution
	if scope.Rows(tx).Select("id", "session_id", "started_at", "finished_at", "status").Take(&x, "id = ? AND session_id = ?", s.ExecutionID, s.SessionID).Error != nil || x.StartedAt == nil {
		return out, ErrDenied
	}
	var w model.ExecutionWorkspace
	if scope.Rows(tx).Take(&w, "execution_id = ? AND session_id = ?", s.ExecutionID, s.SessionID).Error != nil || w.Binding != g.Installation || w.LaunchFence != s.Fence || w.LaunchHolderID != g.HolderID || w.AccessRevision != epoch || w.RepositoryCommit != session.RepositoryCommit || w.EnvironmentDigest != session.EnvironmentDigest {
		return out, ErrDenied
	}
	input, err := workspace.PinnedAgentInput(w)
	if err != nil || input.Digest != g.InputDigest || input.RunMode != g.Mode || input.JiraEnabled {
		return out, ErrDenied
	}
	var p model.WorkspacePhase
	if tx.Take(&p, "execution_id = ? AND phase = ?", s.ExecutionID, workspace.Agent).Error != nil || p.LaunchFence != s.Fence || p.PodUID != g.PodID.String() || p.PlanDigest != g.PhasePlanDigest || p.CredentialDigest != g.CertificateDigest ||
		p.ActivatedAt == nil || p.CredentialIssuedAt == nil || p.CredentialExpiresAt == nil || p.SecretObservedAt == nil {
		return out, ErrDenied
	}
	// Ordinary historical authorization still rejects mixed execution
	// or fence rows. The activated root helper has separately validated
	// both precise segments; here additionally reject any inconsistent
	// old execution rows, without treating legitimate successor rows as
	// evidence for the old source.
	var foreign int64
	if activated == nil {
		if tx.Model(&model.InteractiveEvent{}).Where("session_id = ? AND (execution_id <> ? OR fence <> ? OR owner_id <> ? OR team_id <> ?)", s.SessionID, s.ExecutionID, s.Fence, s.OwnerID, s.TeamID).Count(&foreign).Error != nil || foreign != 0 {
			return out, ErrDenied
		}
	} else if activated.PredecessorExecutionID != s.ExecutionID || activated.SessionID != s.SessionID || tx.Model(&model.InteractiveEvent{}).Where("execution_id = ? AND (session_id <> ? OR fence <> ? OR owner_id <> ? OR team_id <> ?)", s.ExecutionID, s.SessionID, s.Fence, s.OwnerID, s.TeamID).Count(&foreign).Error != nil || foreign != 0 {
		return out, ErrDenied
	}
	frozen, err := model.CheckSessionEnvironment(tx, s.SessionID, scope)
	if err != nil || frozen.ManifestDigest != w.EnvironmentDigest || frozen.ResolutionDigest != w.ResolutionDigest {
		return out, ErrDenied
	}
	return b.interactiveSourceFromPin(tx, pin, g.ModelPin(), nil)
}

func (b *Broker) interactiveOwnerReplayCheck(ctx context.Context, proof interactiveOwnerProof) (interactiveSourceDelivery, error) {
	var out interactiveSourceDelivery
	if b == nil {
		return out, ErrDenied
	}
	err := b.trustedTx(ctx, func(tx *gorm.DB) error {
		var err error
		out, err = b.interactiveOwnerReplayLocked(tx, proof)
		return err
	})
	if err != nil {
		out.clear()
		return interactiveSourceDelivery{}, ErrDenied
	}
	return out, nil
}

func (b *Broker) authorizeInteractiveOwnerReplay(ctx context.Context, proof interactiveOwnerProof) (interactiveSourceDelivery, error) {
	return b.reauthorizeInteractiveSource(ctx, func(ctx context.Context) (interactiveSourceDelivery, error) {
		return b.interactiveOwnerReplayCheck(ctx, proof)
	})
}

func (b *Broker) interactiveOwnerReplayGuard(expected interactiveSourceAuthorization, proof interactiveOwnerProof) interactive.OwnerGuard {
	return func(tx *gorm.DB, owner model.Scope, sessionID uuid.UUID) error {
		if owner.Owner != proof.scope.OwnerID || owner.Team != proof.scope.TeamID || sessionID != proof.scope.SessionID {
			return ErrDenied
		}
		current, err := b.interactiveOwnerReplayLocked(tx, proof)
		defer current.clear()
		if err != nil || current.auth != expected {
			return ErrDenied
		}
		return nil
	}
}

// replayInteractiveOwner releases a bounded encrypted journal page only
// after a second current source/owner authorization. The private management
// listener must call this anew for every page or reconnect; it must not
// cache this authorization across an SSE stream.
func (b *Broker) replayInteractiveOwner(ctx context.Context, journal *interactive.Journal, proof interactiveOwnerProof, after int64) (interactive.ReplayPage, error) {
	if journal == nil || after < 0 {
		return interactive.ReplayPage{}, interactive.ErrDenied
	}
	first, err := b.authorizeInteractiveOwnerReplay(ctx, proof)
	if err != nil {
		return interactive.ReplayPage{}, interactive.ErrDenied
	}
	defer first.clear()
	page, err := journal.Replay(ctx, interactive.Scope(proof.scope), after, b.interactiveOwnerReplayGuard(first.auth, proof))
	if err != nil {
		return interactive.ReplayPage{}, err
	}
	now, err := b.authorizeInteractiveOwnerReplay(ctx, proof)
	defer now.clear()
	if err != nil || now.auth != first.auth {
		return interactive.ReplayPage{}, interactive.ErrDenied
	}
	return page, nil
}
