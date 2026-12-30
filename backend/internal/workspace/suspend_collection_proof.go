package workspace

import (
	"context"
	"errors"
	"gorm.io/gorm"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
)

// Only the control-authored immutable collection receipt is visible to
// the worker. No worker may open or write either encrypted candidate.
// The receipt is bound to the exact current stopped allocation, native
// stop authorization and authenticated collector transfer.
func (l *locked) suspendCollectionProven(all map[string]*model.WorkspacePhase, collectorFinished time.Time, requireUnexpired bool) bool {
	w := l.row
	if w == nil || w.AgentRunMode != env.WorkspaceInteractiveV1 || w.ArtifactID != nil || w.ArtifactDigest != "" ||
		!completed(all[Stage]) || !completed(all[Agent]) || all[Collector] == nil || collectorFinished.IsZero() ||
		!hashValid(w.CollectorDigest, 32) || !hashValid(w.StageSenderDigest, 32) || w.StageSenderDigest != w.StageReceiverDigest {
		return false
	}
	agent := all[Agent]
	if !l.suspendStopProvenAt(*agent.TerminalFinishedAt, requireUnexpired) || VerifyCompletedProviderPhase(l.identity(agent), *agent, l.now) != nil {
		return false
	}
	var stop model.InteractiveSuspendStopProof
	if l.tx.Take(&stop, "execution_id = ?", w.ExecutionID).Error != nil {
		return false
	}
	var receipt model.InteractiveWorkspaceCheckpointProof
	if l.tx.Take(&receipt, "execution_id = ?", w.ExecutionID).Error != nil ||
		receipt.SessionID != w.SessionID || receipt.OwnerID != w.OwnerID || receipt.TeamID != w.TeamID || receipt.Fence != w.LaunchFence ||
		receipt.GrantGeneration == uuid.Nil || receipt.GrantGeneration != stop.GrantGeneration || receipt.CheckpointID != stop.CheckpointID ||
		receipt.TerminalDigest != agent.TerminalDigest || receipt.CollectorDigest != w.CollectorDigest ||
		receipt.ReservationTag != stop.IntentTag || receipt.NativeContentTag != stop.NativeTag ||
		receipt.KeyID == "" || !hashValid(receipt.ReceiptTag, 32) ||
		receipt.CreatedMillis < agent.TerminalFinishedAt.UnixMilli() || receipt.CreatedMillis > collectorFinished.UnixMilli() ||
		receipt.ExpiresMillis <= receipt.CreatedMillis || receipt.ExpiresMillis > stop.RetainUntilMillis ||
		(requireUnexpired && l.now.UnixMilli() >= receipt.ExpiresMillis) {
		return false
	}
	return true
}
func (l *locked) completedSuspended(all map[string]*model.WorkspacePhase, requireUnexpired bool) bool {
	p := all[Collector]
	return completed(p) && l.suspendCollectionProven(all, *p.TerminalFinishedAt, requireUnexpired) &&
		VerifyCompletedProviderPhase(l.identity(p), *p, l.now) == nil && VerifyCompletedProviderPhase(l.identity(all[Stage]), *all[Stage], l.now) == nil
}

// A controller can report a positively stale source entitlement or an
// authenticated but invalid/expired candidate. Neither is successful
// suspension. Transient errors leave the guarded allocation retryable.
var ErrSuspensionAccessRevoked = errors.New("suspension source access revoked")
var ErrSuspensionCandidateInvalid = errors.New("suspension candidate invalid")

type SuspensionVerifier func(*gorm.DB, model.Scope, uuid.UUID, model.InteractiveWorkspaceCheckpointProof) error

func (l *locked) suspendedVerified(all map[string]*model.WorkspacePhase) bool {
	w := l.row
	if w == nil || w.SuspendVerifiedAt == nil || !hashValid(w.SuspendReceiptTag, 32) || !completed(all[Collector]) || w.SuspendVerifiedAt.Before(*all[Collector].AbsentAt) ||
		(w.ReclaimRequestedAt != nil && w.SuspendVerifiedAt.After(*w.ReclaimRequestedAt)) {
		return false
	}
	var proof model.InteractiveWorkspaceCheckpointProof
	return l.tx.Take(&proof, "execution_id = ?", w.ExecutionID).Error == nil && proof.ReceiptTag == w.SuspendReceiptTag
}

// ObserveSuspension authenticates the exact two retained candidates using
// trusted control's fresh source/policy verifier before reclaim intent.
// The separate marker is only written by control, never the worker.
func (j *Journal) ObserveSuspension(ctx context.Context, r Ref, verify SuspensionVerifier) error {
	if verify == nil {
		return ErrUncertain
	}
	return j.transaction(ctx, r, true, func(l *locked) error {
		all, e := l.phases()
		if e != nil {
			return e
		}
		if l.lease.Phase != Cleaning || l.lease.Result != model.Suspended || l.authorize() != nil || !l.completedSuspended(all, true) || l.row.ReclaimRequestedAt != nil {
			return ErrUncertain
		}
		var proof model.InteractiveWorkspaceCheckpointProof
		if e = l.tx.Take(&proof, "execution_id = ?", l.execution.ID).Error; e != nil {
			return ErrUncertain
		}
		if e = verify(l.tx, l.scope, l.session.ID, proof); e != nil {
			return e
		}
		if l.row.SuspendVerifiedAt != nil {
			if !l.suspendedVerified(all) {
				return ErrUncertain
			}
			return nil
		}
		return l.update(map[string]any{"suspend_verified_at": l.now, "suspend_receipt_tag": proof.ReceiptTag})
	})
}
