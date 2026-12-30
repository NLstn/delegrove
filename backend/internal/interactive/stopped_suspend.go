package interactive

import (
	"context"
	"crypto/hmac"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// StoppedSuspendGuard must independently validate current source/policy and
// the authenticated collector phase, under the same policy/session/lease
// transaction. It is not a native agent guard: that grant is historical.
// No installed caller is enabled until the stop/collection state machine
// and actual reclamation have been qualified.
type StoppedSuspendGuard func(*gorm.DB) (NativeScope, error)

// StoppedSuspendEvidence is private, non-plaintext provenance for sealing
// a full-tree checkpoint against an independently authorized fresh base.
// It is neither the encrypted workspace candidate nor a reclaim receipt.
type StoppedSuspendEvidence struct {
	Scope                                                          NativeScope
	CheckpointID                                                   uuid.UUID
	Installation, TerminalDigest, ReservationTag, NativeContentTag string
	RetainUntilMillis                                              int64
}

func (StoppedSuspendEvidence) String() string   { return "[private stopped suspend evidence]" }
func (StoppedSuspendEvidence) GoString() string { return "[private stopped suspend evidence]" }

// VerifyStoppedSuspendForCollection validates historical native data only
// after positive durable exact agent terminal and absence evidence. The
// collector must call it within its own locked current source/phase
// authorization and repeat it inside candidate persistence. This wrapper
// is an isolated qualification entrypoint, not an installed API.
func (j *Journal) VerifyStoppedSuspendForCollection(ctx context.Context, guard StoppedSuspendGuard, canaries [][]byte) (StoppedSuspendEvidence, error) {
	var out StoppedSuspendEvidence
	if guard == nil || len(canaries) == 0 {
		return out, ErrDenied
	}
	e := j.transaction(ctx, func(tx *gorm.DB) error {
		var err error
		out, err = j.keys.VerifyStoppedSuspendInTransaction(tx, guard, canaries)
		return err
	})
	if e != nil {
		return StoppedSuspendEvidence{}, e
	}
	return out, nil
}

// VerifyStoppedSuspendInTransaction requires the caller's existing
// policy/session/lease lock. Guard must freshly authorize the non-agent
// collector and source, never trust an old workload bearer or a caller's
// claimed terminal status. Verify every persisted phase and grant binding
// and decrypt/requalify the exact candidate before returning provenance.
func (k *Keyring) VerifyStoppedSuspendInTransaction(tx *gorm.DB, guard StoppedSuspendGuard, canaries [][]byte) (StoppedSuspendEvidence, error) {
	return k.verifyStoppedSuspend(tx, guard, canaries, 0)
}

// VerifyReclaimedSuspendInTransaction additionally requires the durable
// exact reclaim and prior cryptographic verification marker; current
// settlement authentication is mandatory in the caller's guard.
func (k *Keyring) VerifyReclaimedSuspendInTransaction(tx *gorm.DB, guard StoppedSuspendGuard, canaries [][]byte) (StoppedSuspendEvidence, error) {
	return k.verifyStoppedSuspend(tx, guard, canaries, 1)
}

// VerifyRetainedSuspendInTransaction is only for independently authorized
// current owner/source resume qualification. The old lease must already be
// terminal suspended and its storage positively reclaimed and finalized.
// Historical lease expiry is expected; retained ciphertext expiry remains
// strict. This never renews authority or admits a replacement execution.
func (k *Keyring) VerifyRetainedSuspendInTransaction(tx *gorm.DB, guard StoppedSuspendGuard, canaries [][]byte) (StoppedSuspendEvidence, error) {
	return k.verifyStoppedSuspend(tx, guard, canaries, 2)
}
func (k *Keyring) verifyStoppedSuspend(tx *gorm.DB, guard StoppedSuspendGuard, canaries [][]byte, mode int) (StoppedSuspendEvidence, error) {
	retained := mode == 2
	reclaimed := mode >= 1
	var out StoppedSuspendEvidence
	if tx == nil || k == nil || guard == nil || len(canaries) == 0 {
		return out, ErrDenied
	}
	s, e := guard(tx)
	if e != nil || !s.valid() {
		return out, ErrDenied
	}
	now, e := capacity.Now(tx)
	if e != nil {
		return out, ErrUnavailable
	}
	nowMS := now.UnixMilli()
	owner := model.Scope{Owner: s.Scope.OwnerID, Team: s.Scope.TeamID}
	session, e := scopedSession(tx, s.Scope.SessionID, owner, true)
	if e != nil || (retained && session.Status != model.Suspended) || (!retained && session.Status != model.Running) {
		return out, ErrDenied
	}
	var lease model.WorkerLease
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&lease, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ?", s.Scope.ExecutionID, s.Scope.SessionID, s.Scope.OwnerID, s.Scope.TeamID).Error != nil ||
		lease.Fence != s.Scope.Fence || lease.Adapter != session.ExecutionAdapter || lease.Binding != session.ExecutionBinding ||
		lease.Result != model.Suspended || (retained && lease.Phase != "terminal") || (!retained && (lease.Phase != "cleaning" || !now.Before(lease.ExpiresAt) || !now.Before(lease.Deadline))) {
		return out, ErrDenied
	}
	var execution model.Execution
	if tx.Select("id", "status", "finished_at").Take(&execution, "id = ? AND session_id = ? AND owner_id = ? AND team_id = ?", s.Scope.ExecutionID, s.Scope.SessionID, s.Scope.OwnerID, s.Scope.TeamID).Error != nil ||
		(retained && (execution.Status != model.Suspended || execution.FinishedAt == nil)) || (!retained && (execution.Status != model.Running || execution.FinishedAt != nil)) {
		return out, ErrDenied
	}
	epoch, e := owner.AccessEpoch(tx)
	if e != nil {
		return out, ErrDenied
	}
	var w model.ExecutionWorkspace
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&w, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ?", s.Scope.ExecutionID, s.Scope.SessionID, s.Scope.OwnerID, s.Scope.TeamID).Error != nil ||
		w.AgentRunMode != env.WorkspaceInteractiveV1 || w.Binding != lease.Binding || !model.ValidExecutionBinding(w.Binding) || w.LaunchFence != s.Scope.Fence || w.LaunchHolderID != lease.HolderID || w.AccessRevision != epoch ||
		w.AbortedAt != nil || (retained != (w.FinalizedAt != nil)) || w.ArtifactID != nil || w.ArtifactDigest != "" ||
		!validTag(w.StageSenderDigest) || w.StageSenderDigest != w.StageReceiverDigest {
		return out, ErrDenied
	}
	if reclaimed {
		if w.ReclaimRequestedAt == nil || w.ReclaimedAt == nil || w.SuspendVerifiedAt == nil || !validTag(w.SuspendReceiptTag) || !validTag(w.ReclaimProofDigest) ||
			w.SuspendVerifiedAt.After(*w.ReclaimRequestedAt) || w.ReclaimRequestedAt.After(*w.ReclaimedAt) {
			return out, ErrDenied
		}
		if retained && (execution.FinishedAt.Before(*w.ReclaimedAt) || w.FinalizedAt.Before(*w.ReclaimedAt)) {
			return out, ErrDenied
		}
	} else if w.ReclaimRequestedAt != nil || w.ReclaimedAt != nil {
		return out, ErrDenied
	}
	var phase model.WorkspacePhase
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&phase, "execution_id = ? AND phase = ?", s.Scope.ExecutionID, "agent").Error != nil ||
		phase.LaunchFence != s.Scope.Fence || phase.NamespaceUID != w.NamespaceUID || phase.CreateRequestedAt == nil || phase.BoundAt == nil || phase.ActivationRequestedAt == nil || phase.ActivatedAt == nil ||
		phase.TerminalObservedAt == nil || phase.TerminalFinishedAt == nil || phase.AbsentAt == nil || !phase.TerminalSuccess || !validTag(phase.TerminalDigest) ||
		phase.SecretObservedAt == nil || phase.SecretRemovedAt == nil || phase.CredentialIssuedAt == nil || phase.CredentialExpiresAt == nil ||
		phase.AbsentAt.Before(*phase.TerminalObservedAt) || phase.TerminalFinishedAt.After(now.Add(5*time.Second)) {
		return out, ErrConflict
	}
	pod, e := uuid.Parse(phase.PodUID)
	if e != nil || pod == uuid.Nil || pod.String() != phase.PodUID {
		return out, ErrConflict
	}
	var grant model.InteractiveRuntimeGrant
	if tx.Take(&grant, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND generation = ?", s.Scope.ExecutionID, s.Scope.SessionID, s.Scope.OwnerID, s.Scope.TeamID, s.Scope.Fence, s.Generation).Error != nil ||
		grant.Mode != env.WorkspaceInteractiveV1 || grant.Installation != w.Binding || grant.HolderID != w.LaunchHolderID || grant.PodID != pod ||
		grant.InputDigest != w.AgentInputDigest || grant.PhasePlanDigest != phase.PlanDigest || grant.CertificateDigest != phase.CredentialDigest ||
		!validTag(grant.InputDigest) || !validTag(grant.PhasePlanDigest) || !validTag(grant.CertificateDigest) ||
		grant.AccessEpoch != w.AccessRevision || grant.KeyID == "" || grant.IssuedMillis <= 0 || grant.ExpiresMillis-grant.IssuedMillis > runtimegrant.MaxLife.Milliseconds() ||
		grant.ExpiresMillis != phase.CredentialExpiresAt.UnixMilli() || !grant.ModelPin().Valid() {
		return out, ErrDenied
	}
	var stop model.InteractiveSuspendStopProof
	if tx.Take(&stop, "execution_id = ?", s.Scope.ExecutionID).Error != nil || !validSuspendStop(stop) || suspendStopScope(stop) != s || stop.Installation != w.Binding ||
		stop.CapturedMillis < grant.IssuedMillis || stop.StopByMillis > grant.ExpiresMillis || nowMS >= stop.RetainUntilMillis ||
		phase.TerminalFinishedAt.UnixMilli() < stop.AuthorizedMillis || phase.TerminalFinishedAt.UnixMilli() >= stop.StopByMillis ||
		!hmac.Equal([]byte(stop.StopTag), []byte(k.suspendStopTag(stop, grant.ModelPin()))) {
		return out, ErrConflict
	}
	// Never treat ordinary successful Finish as a suspension.
	var n int64
	if tx.Model(&model.InteractiveFinishProof{}).Where("execution_id = ?", s.Scope.ExecutionID).Count(&n).Error != nil || n != 0 {
		return out, ErrConflict
	}
	intent, e := suspendLookup(tx, s)
	if e != nil || intent.CheckpointID != stop.CheckpointID || intent.RequestID != stop.RequestID || intent.IntentTag != stop.IntentTag ||
		!k.verifySuspend(intent, grant.ModelPin()) || stop.CapturedMillis < intent.ReservedMillis || stop.CapturedMillis >= intent.CaptureByMillis || stop.StopByMillis > intent.CaptureByMillis {
		return out, ErrConflict
	}
	c, e := scopedCursor(tx, s.Scope, false)
	if e != nil || c.ExecutionID == nil || *c.ExecutionID != s.Scope.ExecutionID || c.LastCommandSequence != intent.CommandSequence || c.LastSequence != intent.EventSequence {
		return out, ErrConflict
	}
	native, e := nativeLookup(tx, s)
	if e != nil || native.State != "bound" || native.Revision != intent.NativeRevision || native.PayloadTag != intent.CheckpointTag || native.LastEventSequence != intent.EventSequence || nowMS >= native.RetainUntilMillis {
		return out, ErrConflict
	}
	payload, e := k.openNative(native, s)
	if e != nil {
		return out, e
	}
	f, e := finishLookup(tx, s)
	if e != nil || f.State != "ready" || f.ReadyID != intent.ReadyID || f.ReadyMillis != intent.ReadyMillis || f.ExpiresMillis != intent.ReadyExpiresMillis || !matchFinishRecord(f, native, c) {
		return out, ErrConflict
	}
	if e = noOutstandingFinishActivity(tx, s.Scope); e != nil {
		return out, e
	}
	history, e := k.reconstructCheckpointPrompts(tx, s.Scope, c.LastCommandSequence, now)
	if e != nil {
		return out, e
	}
	expected := NativeCheckpointExpectation{Scope: s, CheckpointID: stop.CheckpointID, RuntimeID: payload.RuntimeID, Anchor: payload.Anchor, ModelAlias: grant.ModelAlias, WorkspaceDirectory: privateCheckpointWorkspaceDirectory, Prompts: history.Prompts}
	var candidate model.InteractiveNativeCheckpoint
	if tx.Take(&candidate, "execution_id = ?", s.Scope.ExecutionID).Error != nil {
		return out, ErrConflict
	}
	record, ok := checkpointRecord(candidate)
	defer clear(candidate.Ciphertext)
	defer clear(record.Ciphertext)
	if !ok || record.Scope != s || record.CheckpointID != stop.CheckpointID || record.CreatedMillis != stop.CapturedMillis || record.ExpiresMillis != stop.RetainUntilMillis || record.ContentTag != stop.NativeTag || record.KeyID != stop.KeyID {
		return out, ErrConflict
	}
	canonical, e := k.OpenNativeCheckpoint(record, expected, now, canaries)
	if e != nil {
		return out, e
	}
	defer clear(canonical)
	eventExpiry, e := k.matchingCheckpointEvents(tx, s.Scope, c, canonical, now)
	if e != nil {
		return out, e
	}
	if retain := min(intent.RetainUntilMillis, history.RetainUntilMillis, eventExpiry, native.RetainUntilMillis); retain != record.ExpiresMillis {
		return out, ErrConflict
	}
	return StoppedSuspendEvidence{s, stop.CheckpointID, w.Binding, phase.TerminalDigest, intent.IntentTag, record.ContentTag, record.ExpiresMillis}, nil
}
