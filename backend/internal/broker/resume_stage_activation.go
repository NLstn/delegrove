package broker

import (
	"context"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type completedResumeQualification struct {
	resumeSourceQualification
	binding env.WorkspaceResumeBinding
}

// completedResumeStageLocked verifies the exact current starting successor
// after the transfer phase has positively completed and been removed. The
// stage leaf is no longer live. This is an independently authenticated
// trusted controller ref, not an ordinary owner or workload input. It
// returns historical proof only; it cannot start an agent, issue a grant or
// admit a resumed prompt. All network checks happen outside the transaction.
func (b *Broker) completedResumeStageLocked(tx *gorm.DB, ref workspace.Ref, keys *resumeStageKeys, token string) (completedResumeQualification, error) {
	var out completedResumeQualification
	if keys == nil {
		return out, ErrDenied
	}
	dest, e := b.resumeCompletedDestinationLocked(tx, ref, false)
	if e != nil {
		return out, e
	}
	q, e := b.qualifyResumePredecessorLocked(tx, dest.source, keys, token)
	if e != nil || q.destination.resume != dest.source.resume || q.predecessor.partial.Base != dest.base || q.intent != dest.intent {
		return out, ErrDenied
	}
	return completedResumeQualification{q, dest.binding}, nil
}

type resumeCompletedDestination struct {
	source  sourceAuthorization
	base    artifact.TransferProof
	binding env.WorkspaceResumeBinding
	intent  model.InteractiveResumeIntent
}

// resumeCompletedDestinationLocked is a local metadata check, not an
// authenticator. The caller must present either exact controller starting
// authority or a separately verified live successor leaf+bearer.
func (b *Broker) resumeCompletedDestinationLocked(tx *gorm.DB, ref workspace.Ref, live bool) (resumeCompletedDestination, error) {
	var out resumeCompletedDestination
	if b == nil || b.github == nil || ref.ExecutionID == uuid.Nil || ref.SessionID == uuid.Nil || ref.HolderID == uuid.Nil || ref.Fence < 1 || !model.ValidExecutionBinding(ref.Binding) {
		return out, ErrDenied
	}
	var session model.Session
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&session, "id = ?", ref.SessionID).Error != nil || session.OwnerID == nil || session.TeamID == nil || session.Status != model.Running || session.RunnerMode != "shared" || session.ExecutionAdapter != model.WorkspaceAdapter || session.ExecutionBinding != ref.Binding {
		return out, ErrDenied
	}
	scope := model.Scope{Owner: *session.OwnerID, Team: *session.TeamID}
	if scope.Local() || !scope.Valid() || scope.CheckMembership(tx, false) != nil {
		return out, ErrDenied
	}
	var lease model.WorkerLease
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&lease, "execution_id = ? AND session_id = ?", ref.ExecutionID, ref.SessionID).Error != nil || lease.OwnerID == nil || lease.TeamID == nil || *lease.OwnerID != scope.Owner || *lease.TeamID != scope.Team || lease.HolderID != ref.HolderID || lease.Fence != ref.Fence || lease.Adapter != model.WorkspaceAdapter || lease.Binding != ref.Binding || (!live && (lease.Phase != "starting" || lease.WorkStartedAt != nil)) || (live && (lease.Phase != "executing" || lease.WorkStartedAt == nil)) || lease.Result != "" {
		return out, ErrDenied
	}
	now, e := capacity.Now(tx)
	if e != nil || !now.Before(lease.ExpiresAt) || !now.Before(lease.Deadline) {
		return out, ErrDenied
	}
	var x model.Execution
	if scope.Rows(tx).Take(&x, "id = ? AND session_id = ?", ref.ExecutionID, ref.SessionID).Error != nil || x.Status != model.Running || x.StartedAt == nil || x.FinishedAt != nil {
		return out, ErrDenied
	}
	var w model.ExecutionWorkspace
	if scope.Rows(tx).Take(&w, "execution_id = ? AND session_id = ?", ref.ExecutionID, ref.SessionID).Error != nil || w.Binding != ref.Binding || w.LaunchHolderID != ref.HolderID || w.LaunchFence != ref.Fence || w.RepositoryCommit != session.RepositoryCommit || w.EnvironmentDigest != session.EnvironmentDigest || w.AbortedAt != nil || w.ReclaimRequestedAt != nil || w.ReclaimedAt != nil || w.FinalizedAt != nil {
		return out, ErrDenied
	}
	epoch, e := scope.AccessEpoch(tx)
	if e != nil || epoch != w.AccessRevision {
		return out, ErrDenied
	}
	var n int64
	if tx.Model(&model.WorkspacePhase{}).Where("execution_id = ? AND phase <> ?", ref.ExecutionID, workspace.Stage).Count(&n).Error != nil || (!live && n != 0) || (live && n != 1) {
		return out, ErrDenied
	}
	if tx.Model(&model.ExternalWorkload{}).Where("execution_id = ?", ref.ExecutionID).Count(&n).Error != nil || (!live && n != 0) || (live && n != 1) {
		return out, ErrDenied
	}
	var receipt model.SourceStageReceipt
	if scope.Rows(tx).Take(&receipt, "execution_id = ? AND session_id = ?", ref.ExecutionID, ref.SessionID).Error != nil || receipt.State != sourceHandedOff || receipt.HandedOffAt == nil {
		return out, ErrDenied
	}
	link, ok := receiptResumeLink(receipt)
	if !ok || link.empty() {
		return out, ErrDenied
	}
	selected, e := b.githubSelect(tx, scope, func(repo artifact.GitHubBinding) bool { return repo.MatchesRepositoryURL(session.Repository) })
	if e != nil {
		return out, e
	}
	frozen, e := model.CheckSessionEnvironment(tx, session.ID, scope)
	if e != nil || frozen.ManifestDigest != w.EnvironmentDigest || frozen.ResolutionDigest != w.ResolutionDigest {
		return out, ErrDenied
	}
	dest := sourceAuthorization{ref: SourceStageRef{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, HolderID: ref.HolderID, Fence: ref.Fence, Binding: ref.Binding}, scope: scope, github: selected, repository: session.Repository, commit: session.RepositoryCommit, manifest: w.EnvironmentDigest, resolution: w.ResolutionDigest, revision: epoch, scratchMiB: session.ScratchMiB, deadline: lease.Deadline.UTC(), resume: link}
	if !sourceReceiptMatches(receipt, dest, receipt.StageID) || !sourceHandoffMatchesWorkspace(tx, w, receipt) {
		return out, ErrDenied
	}
	var p model.WorkspacePhase
	if tx.Take(&p, "execution_id = ? AND phase = ?", ref.ExecutionID, workspace.Stage).Error != nil || p.SecretRemovedAt == nil || p.AbsentAt == nil || p.TerminalObservedAt == nil || p.TerminalFinishedAt == nil || !p.TerminalSuccess || p.AbsentAt.Before(*p.TerminalObservedAt) {
		return out, ErrDenied
	}
	stageIdentity := workspace.PhaseIdentity{ExecutionID: w.ExecutionID, Binding: w.Binding, LaunchFence: w.LaunchFence, NamespaceUID: w.NamespaceUID, ClaimUID: w.ClaimUID, PVUID: w.PVUID, VolumeDigest: w.VolumeDigest, Phase: p.Phase, Name: p.PodName, PlanDigest: p.PlanDigest, PodUID: p.PodUID}
	if workspace.VerifyCompletedProviderPhase(stageIdentity, p, now) != nil {
		return out, ErrDenied
	}

	var intent model.InteractiveResumeIntent
	if tx.Take(&intent, "successor_execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ?", ref.ExecutionID, ref.SessionID, scope.Owner, scope.Team).Error != nil || intent.PredecessorExecutionID != link.Predecessor || intent.CheckpointID != link.Checkpoint || intent.IntentTag != link.IntentTag || intent.PredecessorFence < 1 || intent.AccessEpoch != epoch || intent.Installation != ref.Binding {
		return out, ErrDenied
	}
	base, delivered := receiptBaseProof(receipt), receiptDeliveredProof(receipt)
	bound := env.WorkspaceResumeBinding{SessionID: ref.SessionID, ExecutionID: ref.ExecutionID, Fence: ref.Fence, PredecessorExecutionID: link.Predecessor, PredecessorFence: intent.PredecessorFence, CheckpointID: link.Checkpoint, IntentTag: link.IntentTag, StageID: receipt.StageID, StageDigest: w.StageSenderDigest, BaseCommit: dest.commit, BaseTree: base.GitTree, RestoredTree: delivered.GitTree, RestoredWireSHA256: delivered.WireSHA256}
	if !bound.Valid() {
		return out, ErrDenied
	}
	return resumeCompletedDestination{dest, base, bound, intent}, nil
}

// qualifyCompletedResumeStage is intentionally a private read-only control
// operation. A caller must first authenticate the current controller ref.
// Verify actual upstream current ownership, approved branch and exact
// original Git base, then recheck the complete local proof under lock.
func (b *Broker) qualifyCompletedResumeStage(ctx context.Context, ref workspace.Ref, keys *resumeStageKeys) (completedResumeQualification, error) {
	return b.withCompletedResumeStage(ctx, ref, keys, nil)
}

// withCompletedResumeStage rechecks exact current source before and after
// the optional private operation. A failed operation cannot return input.
func (b *Broker) withCompletedResumeStage(ctx context.Context, ref workspace.Ref, keys *resumeStageKeys, perform func(completedResumeQualification, string) error) (completedResumeQualification, error) {
	var zero completedResumeQualification
	if b == nil {
		return zero, ErrDenied
	}
	check := func(ctx context.Context, token string) (completedResumeQualification, error) {
		var q completedResumeQualification
		e := b.trustedTx(ctx, func(tx *gorm.DB) error {
			var err error
			q, err = b.completedResumeStageLocked(tx, ref, keys, token)
			return err
		})
		return q, e
	}
	first, e := check(ctx, "")
	if e != nil {
		return zero, e
	}
	token, e := b.GitHubCredentials().Read(ctx, first.destination.scope, first.destination.github.credential)
	if e != nil {
		return zero, e
	}
	guard := func(ctx context.Context) error {
		current, e := check(ctx, token)
		if e != nil || current != first {
			return ErrDenied
		}
		return nil
	}
	a, e := b.github.AuthorizeChecked(ctx, first.destination.github.binding, first.destination.commit, token, guard)
	if e != nil || a.Commit() != first.destination.commit || a.Tree() != first.predecessor.partial.Base.GitTree || guard(ctx) != nil {
		return zero, ErrDenied
	}
	if perform != nil {
		if e = perform(first, token); e != nil || guard(ctx) != nil {
			return zero, ErrDenied
		}
		a, e = b.github.AuthorizeChecked(ctx, first.destination.github.binding, first.destination.commit, token, guard)
		if e != nil || a.Commit() != first.destination.commit || a.Tree() != first.binding.BaseTree || guard(ctx) != nil {
			return zero, ErrDenied
		}
	}
	return first, nil
}
