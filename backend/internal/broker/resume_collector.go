package broker

import (
	"github.com/nlstn/delegrove/backend/internal/artifact"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
)

// Comparable private provenance carried through every upstream and final
// locked collector check. No plaintext or credential is retained here.
type restoredCollectorAuthorization struct {
	bound       env.WorkspaceResumeBinding
	predecessor retainedSuspensionEvidence
	intent      model.InteractiveResumeIntent
	modelPin    model.InteractiveModelPin
	delivered   artifact.TransferProof
}

// restoredCollectorLocked is reachable only after independent current
// collector mTLS, stopped interactive Finish and source receipt checks.
// This historical qualifier cannot issue a grant or reopen either runtime.
func (b *Broker) restoredCollectorLocked(tx *gorm.DB, grant workspace.PhaseGrant, w model.ExecutionWorkspace, receipt model.SourceStageReceipt, auth sourceAuthorization, current runtimegrant.RuntimeGrantPin, keys *resumeStageKeys, sourceToken string) (restoredCollectorAuthorization, error) {
	var zero restoredCollectorAuthorization
	if b == nil || keys == nil || keys.runtime == nil || keys.native == nil || keys.workspace == nil || grant.Suspended || auth.resume.empty() || !current.Valid() {
		return zero, ErrDenied
	}
	scope := auth.scope
	bound, e := workspace.New(tx).RestoredPlanBinding(tx.Statement.Context, grant.Ref)
	base, delivered := receiptBaseProof(receipt), receiptDeliveredProof(receipt)
	if e != nil || !bound.Valid() || bound.SessionID != grant.Ref.SessionID || bound.ExecutionID != grant.Ref.ExecutionID || bound.Fence != grant.Ref.Fence ||
		bound.PredecessorExecutionID != auth.resume.Predecessor || bound.CheckpointID != auth.resume.Checkpoint || bound.IntentTag != auth.resume.IntentTag ||
		bound.StageID != receipt.StageID || bound.StageDigest != w.StageSenderDigest || bound.BaseCommit != auth.commit || bound.BaseTree != base.GitTree ||
		bound.RestoredTree != delivered.GitTree || bound.RestoredWireSHA256 != delivered.WireSHA256 || current.Binding.InputDigest != w.AgentInputDigest {
		return zero, ErrDenied
	}
	var intent model.InteractiveResumeIntent
	if tx.Take(&intent, "successor_execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ?", bound.ExecutionID, bound.SessionID, scope.Owner, scope.Team).Error != nil ||
		intent.PredecessorExecutionID != bound.PredecessorExecutionID || intent.PredecessorFence != bound.PredecessorFence || intent.CheckpointID != bound.CheckpointID || intent.IntentTag != bound.IntentTag ||
		intent.AccessEpoch != auth.revision || intent.Installation != grant.Ref.Binding {
		return zero, ErrDenied
	}
	var currentGrant model.InteractiveRuntimeGrant
	if tx.Take(&currentGrant, "execution_id = ? AND generation = ?", bound.ExecutionID, current.Generation).Error != nil {
		return zero, ErrDenied
	}
	modelPin := currentGrant.ModelPin()
	if !b.currentSuspendedModelPin(tx, scope, modelPin) {
		return zero, ErrDenied
	}
	oldScope := runtimegrant.Scope{SessionID: bound.SessionID, ExecutionID: bound.PredecessorExecutionID, OwnerID: scope.Owner, TeamID: scope.Team, Fence: bound.PredecessorFence}
	historical, e := b.interactiveStoppedRootSourceLocked(tx, oldScope, keys.native, current, modelPin)
	defer historical.clear()
	if e != nil || historical.auth.pin.Generation != intent.GrantGeneration || historical.auth.modelPin != modelPin ||
		historical.auth.source.github != auth.github || historical.auth.source.commit != auth.commit || historical.auth.source.repository != auth.repository ||
		historical.auth.source.manifest != auth.manifest || historical.auth.source.resolution != auth.resolution || historical.auth.source.revision != auth.revision || historical.auth.proof != base {
		return zero, ErrDenied
	}
	priorCanaries, e := keys.runtime.StoppedArtifactCanaries(historical.auth.pin)
	if e != nil {
		return zero, ErrDenied
	}
	defer clearResumeCanaries(priorCanaries)
	currentCanaries, e := keys.runtime.StoppedArtifactCanaries(current)
	if e != nil {
		return zero, ErrDenied
	}
	defer clearResumeCanaries(currentCanaries)
	canaries := append(append([][]byte(nil), priorCanaries...), currentCanaries...)
	if sourceToken != "" {
		canaries = append(canaries, []byte(sourceToken))
		defer clear(canaries[len(canaries)-1])
	}
	oldNative := interactive.NativeScope{Scope: interactive.Scope(oldScope), Generation: historical.auth.pin.Generation}
	native, e := keys.native.VerifyRetainedSuspendForStoppedSuccessorInTransaction(tx, func(*gorm.DB) (interactive.NativeScope, error) { return oldNative, nil }, current, modelPin, canaries)
	if e != nil || native.Scope != oldNative || native.CheckpointID != bound.CheckpointID {
		return zero, ErrDenied
	}
	var checkpoint model.InteractiveWorkspaceCheckpointProof
	if tx.Take(&checkpoint, "execution_id = ?", oldScope.ExecutionID).Error != nil || checkpoint.SessionID != oldScope.SessionID || checkpoint.OwnerID != scope.Owner || checkpoint.TeamID != scope.Team ||
		checkpoint.Fence != oldScope.Fence || checkpoint.GrantGeneration != oldNative.Generation || checkpoint.CheckpointID != native.CheckpointID || checkpoint.ReceiptTag != intent.ReceiptTag || checkpoint.CollectorDigest == "" {
		return zero, ErrDenied
	}
	partial := artifact.WorkspaceCheckpointExpectation{Scope: artifact.WorkspaceCheckpointScope{SessionID: oldScope.SessionID, ExecutionID: oldScope.ExecutionID, OwnerID: oldScope.OwnerID, TeamID: oldScope.TeamID, Fence: oldScope.Fence, GrantGeneration: oldNative.Generation, CheckpointID: native.CheckpointID}, Installation: native.Installation, Source: auth.github.binding, BaseCommit: auth.commit, Base: base, StageID: historical.auth.stage, TerminalDigest: native.TerminalDigest, CollectorDigest: checkpoint.CollectorDigest, ReservationTag: native.ReservationTag, NativeContentTag: native.NativeContentTag}
	return restoredCollectorAuthorization{bound: bound, predecessor: retainedSuspensionEvidence{source: historical.auth, native: native, proof: checkpoint, partial: partial}, intent: intent, modelPin: modelPin, delivered: delivered}, nil
}
