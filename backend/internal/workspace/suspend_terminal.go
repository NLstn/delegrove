package workspace

import (
	"context"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
)

// suspendStopProven relies only on an immutable control-authored row
// readable by the restricted worker. It cannot decrypt or access the
// native checkpoint. Trusted control re-authenticates that ciphertext
// separately before collection and settlement. Positive provider
// termination must occur inside the exact authorization window.
func (l *locked) suspendStopProven(before time.Time) bool {
	return l.suspendStopProvenAt(before, true)
}
func (l *locked) suspendStopProvenAt(before time.Time, requireUnexpired bool) bool {
	if l.row == nil || l.row.AgentRunMode != env.WorkspaceInteractiveV1 || before.IsZero() || !model.ValidExecutionBinding(l.row.Binding) {
		return false
	}
	w := l.row
	var proof model.InteractiveSuspendStopProof
	if l.tx.Take(&proof, "execution_id = ?", w.ExecutionID).Error != nil ||
		proof.SessionID != w.SessionID || proof.OwnerID != w.OwnerID || proof.TeamID != w.TeamID || proof.Fence != w.LaunchFence || proof.Installation != w.Binding ||
		proof.GrantGeneration == uuid.Nil || proof.RequestID == uuid.Nil || proof.CheckpointID == uuid.Nil || proof.KeyID == "" ||
		!hashValid(proof.IntentTag, 32) || !hashValid(proof.NativeTag, 32) || !hashValid(proof.StopTag, 32) ||
		proof.CapturedMillis <= 0 || proof.AuthorizedMillis < proof.CapturedMillis || proof.StopByMillis <= proof.AuthorizedMillis || proof.StopByMillis-proof.AuthorizedMillis > 15000 ||
		proof.RetainUntilMillis < proof.StopByMillis || proof.RetainUntilMillis-proof.CapturedMillis > 604800000 || (requireUnexpired && l.now.UnixMilli() >= proof.RetainUntilMillis) ||
		before.UnixMilli() < proof.AuthorizedMillis || before.UnixMilli() >= proof.StopByMillis {
		return false
	}
	// A simultaneous ordinary proof is inconsistent even if its fields
	// are malformed. Never let a successful Finish turn into a suspend.
	var n int64
	if l.tx.Model(&model.InteractiveFinishProof{}).Where("execution_id = ?", w.ExecutionID).Count(&n).Error != nil || n != 0 {
		return false
	}
	return true
}

// QualifySuspendedAgentTerminal is a read-only trusted coordinator
// qualification. The supplied terminal evidence must come from the
// actual separate provider receipt for all expected containers, not
// process logs, expiry or object disappearance. No installed dispatcher
// invokes this method: the suspended collector and finalization must
// be wired together before activating the transition.
func (j *Journal) QualifySuspendedAgentTerminal(ctx context.Context, r Ref, evidence TerminalEvidence) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		if l.authorize() != nil || l.lease.Phase != Executing || l.row.ReclaimRequestedAt != nil || l.row.ArtifactID != nil || l.row.ArtifactDigest != "" {
			return ErrUncertain
		}
		p, all, e := l.phaseFor(evidence.Identity, false)
		if e != nil {
			return e
		}
		if p.Phase != Agent || p.BoundAt == nil || p.ActivatedAt == nil || p.ActivationRequestedAt == nil || p.NeverActivatedAt != nil ||
			p.TerminalObservedAt != nil || p.AbsentAt != nil || !completed(all[Stage]) || all[Collector] != nil ||
			!hashValid(l.row.StageSenderDigest, 32) || l.row.StageSenderDigest != l.row.StageReceiverDigest {
			return ErrUncertain
		}
		if evidence.Phase != "Succeeded" || evidence.ExitCode != 0 {
			return ErrUncertain
		}
		if _, e = evidence.digest(l.now); e != nil || !l.suspendStopProven(evidence.FinishedAt) {
			return ErrUncertain
		}
		return nil
	})
}
