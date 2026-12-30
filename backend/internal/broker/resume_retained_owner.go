package broker

import (
	"context"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/managementwire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
)

type retainedResumeOwnerQualification struct {
	source   sourceAuthorization
	bound    env.WorkspaceResumeBinding
	pin      runtimegrant.RuntimeGrantPin
	modelPin model.InteractiveModelPin
	prior    interactiveSourceAuthorization
	lineage  interactive.ActivatedResumeLineage
}

// Only the authenticated historical owner can use this read-only path.
// Live and finalized states have disjoint independently checked proof
// modes; no old or stopped bearer is used to authorize the owner.
func (b *Broker) retainedResumeOwnerLocked(tx *gorm.DB, keys *resumeStageKeys, proof interactiveOwnerProof, finalized bool) (retainedResumeOwnerQualification, error) {
	var zero retainedResumeOwnerQualification
	if b == nil || keys == nil || keys.native == nil || proof.check == nil || proof.check(tx) != nil {
		return zero, ErrDenied
	}
	s := proof.scope
	scope := model.Scope{Owner: s.OwnerID, Team: s.TeamID}
	var g model.InteractiveRuntimeGrant
	if tx.Take(&g, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ?", s.ExecutionID, s.SessionID, s.OwnerID, s.TeamID, s.Fence).Error != nil {
		return zero, ErrDenied
	}
	pin := runtimegrant.RuntimeGrantPin{Binding: runtimegrant.RuntimeBinding{Scope: s, HolderID: g.HolderID, PodID: g.PodID, Installation: g.Installation, InputDigest: g.InputDigest, PhasePlanDigest: g.PhasePlanDigest, CertificateDigest: g.CertificateDigest, AccessEpoch: g.AccessEpoch, Mode: g.Mode}, Generation: g.Generation, KeyID: g.KeyID, IssuedMillis: g.IssuedMillis, ExpiresMillis: g.ExpiresMillis}
	modelPin := g.ModelPin()
	var lineage interactive.ActivatedResumeLineage
	var e error
	if finalized {
		lineage, e = keys.native.InspectFinalizedResumeLineageInTransaction(tx, pin, modelPin)
	} else {
		lineage, e = keys.native.InspectStoppedResumeLineageInTransaction(tx, pin, modelPin)
	}
	if e != nil || lineage.ExecutionID != s.ExecutionID || lineage.SessionID != s.SessionID || !b.currentSuspendedModelPin(tx, scope, modelPin) {
		return zero, ErrDenied
	}
	var session model.Session
	var w model.ExecutionWorkspace
	if scope.Rows(tx).Take(&session, "id = ?", s.SessionID).Error != nil || scope.Rows(tx).Take(&w, "execution_id = ? AND session_id = ?", s.ExecutionID, s.SessionID).Error != nil ||
		w.AgentRunMode != env.WorkspaceInteractiveV1 || w.RepositoryCommit != session.RepositoryCommit || w.EnvironmentDigest != session.EnvironmentDigest || w.AccessRevision != g.AccessEpoch {
		return zero, ErrDenied
	}
	frozen, e := model.CheckSessionEnvironment(tx, s.SessionID, scope)
	if e != nil || frozen.ManifestDigest != w.EnvironmentDigest || frozen.ResolutionDigest != w.ResolutionDigest {
		return zero, ErrDenied
	}
	bound, e := workspace.ReadRestoredPlanBinding(tx, w)
	if e != nil || !bound.Valid() || bound.PredecessorExecutionID != lineage.PredecessorExecutionID || bound.CheckpointID != lineage.CheckpointID {
		return zero, ErrDenied
	}
	var receipt model.SourceStageReceipt
	if scope.Rows(tx).Take(&receipt, "execution_id = ? AND session_id = ?", s.ExecutionID, s.SessionID).Error != nil {
		return zero, ErrDenied
	}
	link, ok := receiptResumeLink(receipt)
	if !ok || link.empty() || link.Predecessor != bound.PredecessorExecutionID || link.Checkpoint != bound.CheckpointID || link.IntentTag != bound.IntentTag {
		return zero, ErrDenied
	}
	selected, e := b.githubSelect(tx, scope, func(repo artifact.GitHubBinding) bool { return repo.MatchesRepositoryURL(session.Repository) })
	if e != nil {
		return zero, ErrDenied
	}
	source := sourceAuthorization{ref: SourceStageRef{ExecutionID: s.ExecutionID, SessionID: s.SessionID, HolderID: g.HolderID, Fence: s.Fence, Binding: g.Installation}, scope: scope, github: selected, repository: session.Repository, commit: session.RepositoryCommit, manifest: w.EnvironmentDigest, resolution: w.ResolutionDigest, revision: w.AccessRevision, scratchMiB: session.ScratchMiB, resume: link}
	if !sourceReceiptMatches(receipt, source, bound.StageID) || !sourceHandoffMatchesWorkspace(tx, w, receipt) || receipt.GitTree != bound.BaseTree || receipt.RestoredGitTree != bound.RestoredTree || receipt.RestoredWireSHA256 != bound.RestoredWireSHA256 {
		return zero, ErrDenied
	}
	old := runtimegrant.Scope{SessionID: s.SessionID, ExecutionID: bound.PredecessorExecutionID, OwnerID: s.OwnerID, TeamID: s.TeamID, Fence: bound.PredecessorFence}
	prior, e := b.interactiveHistoricalSourceScopeLocked(tx, old, &lineage)
	defer prior.clear()
	if e != nil || prior.auth.source.github != source.github || prior.auth.source.commit != source.commit || prior.auth.source.repository != source.repository || prior.auth.source.manifest != source.manifest || prior.auth.source.resolution != source.resolution || prior.auth.source.revision != source.revision || prior.auth.modelPin != modelPin || prior.auth.proof != receiptBaseProof(receipt) {
		return zero, ErrDenied
	}
	var intent model.InteractiveResumeIntent
	if tx.Take(&intent, "successor_execution_id = ? AND predecessor_execution_id = ?", s.ExecutionID, bound.PredecessorExecutionID).Error != nil ||
		intent.PredecessorFence != bound.PredecessorFence || intent.GrantGeneration != prior.auth.pin.Generation || intent.CheckpointID != bound.CheckpointID || intent.IntentTag != bound.IntentTag {
		return zero, ErrDenied
	}
	return retainedResumeOwnerQualification{source, bound, pin, modelPin, prior.auth, lineage}, nil
}

func (b *Broker) qualifyRetainedResumeOwner(ctx context.Context, keys *resumeStageKeys, proof interactiveOwnerProof, finalized bool) (retainedResumeOwnerQualification, error) {
	var zero retainedResumeOwnerQualification
	check := func(ctx context.Context) (retainedResumeOwnerQualification, error) {
		var q retainedResumeOwnerQualification
		e := b.trustedTx(ctx, func(tx *gorm.DB) error {
			var e error
			q, e = b.retainedResumeOwnerLocked(tx, keys, proof, finalized)
			return e
		})
		return q, e
	}
	first, e := check(ctx)
	if e != nil {
		return zero, ErrDenied
	}
	token, e := b.GitHubCredentials().Read(ctx, first.source.scope, first.source.github.credential)
	if e != nil {
		return zero, ErrDenied
	}
	guard := func(ctx context.Context) error {
		q, e := check(ctx)
		if e != nil || q != first {
			return ErrDenied
		}
		return nil
	}
	upstream, e := b.github.AuthorizeChecked(ctx, first.source.github.binding, first.source.commit, token, guard)
	if e != nil || upstream.Commit() != first.bound.BaseCommit || upstream.Tree() != first.bound.BaseTree || guard(ctx) != nil || ctx.Err() != nil {
		return zero, ErrDenied
	}
	return first, nil
}

func (b *Broker) retainedRestoredManagementOperation(keys *resumeStageKeys, finalized bool) managementOwnerOperation {
	return func(ctx context.Context, proof interactiveOwnerProof, path string, body any) (any, error) {
		// No historical mode can submit, decide, finish or resurrect a
		// pending runtime capability. Only explicit data read operations.
		if path != wire.ReplayPath && path != wire.PendingPermissionsPath && path != wire.FinishStatusPath && path != wire.MessageStatusPath {
			return nil, interactive.ErrDenied
		}
		first, e := b.qualifyRetainedResumeOwner(ctx, keys, proof, finalized)
		if e != nil {
			return nil, interactive.ErrDenied
		}
		qualify := func(tx *gorm.DB) (runtimegrant.RuntimeGrantPin, model.InteractiveModelPin, error) {
			current, e := b.retainedResumeOwnerLocked(tx, keys, proof, finalized)
			if e != nil || current != first {
				return runtimegrant.RuntimeGrantPin{}, model.InteractiveModelPin{}, ErrDenied
			}
			return current.pin, current.modelPin, nil
		}
		ownerGuard := func(tx *gorm.DB, owner model.Scope, session uuid.UUID) error {
			if owner != first.source.scope || session != first.bound.SessionID {
				return ErrDenied
			}
			return proof.check(tx)
		}
		journal, e := interactive.NewJournal(b.db, keys.native)
		if e != nil {
			return nil, interactive.ErrDenied
		}
		var out any
		switch path {
		case wire.ReplayPath:
			after := body.(wire.ReplayRequest).After
			page, err := journal.ReplayRetainedResume(ctx, interactive.Scope(proof.scope), after, finalized, ownerGuard, qualify)
			if err != nil {
				return nil, err
			}
			out, e = wire.ProjectReplay(page, after)
		case wire.MessageStatusPath:
			v, err := journal.GetRetainedResumeMessageStatus(ctx, interactive.Scope(proof.scope), body.(wire.IDRequest).ID, finalized, ownerGuard, qualify)
			if err != nil {
				return nil, err
			}
			out = wire.ProjectMessage(v)
		case wire.PendingPermissionsPath, wire.FinishStatusPath:
			e = b.trustedTx(ctx, func(tx *gorm.DB) error {
				if _, _, e := qualify(tx); e != nil {
					return ErrDenied
				}
				if path == wire.PendingPermissionsPath {
					// The independently proven accepted Finish has no
					// outstanding commands, permissions or inference.
					out = wire.ProjectPending(nil)
				} else {
					var finish model.InteractiveFinish
					if tx.Take(&finish, "execution_id = ? AND grant_generation = ?", proof.scope.ExecutionID, first.pin.Generation).Error != nil || finish.State != "accepted" || finish.RequestID == nil {
						return ErrDenied
					}
					status := wire.ProjectFinish(interactive.FinishStatus{ReadyID: finish.ReadyID, RequestID: finish.RequestID, State: finish.State, ExpiresMillis: finish.ExpiresMillis})
					out = wire.FinishResponse{Status: &status}
				}
				return nil
			})
		}
		if e != nil {
			return nil, e
		}
		current, e := b.qualifyRetainedResumeOwner(ctx, keys, proof, finalized)
		if e != nil || current != first || ctx.Err() != nil {
			return nil, interactive.ErrDenied
		}
		return out, nil
	}
}
