package interactive

import (
	"crypto/hmac"
	"errors"
	"math"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// ResumeReservation is control-only metadata, not authority to start a
// workload. An exact retry returns the same prospective execution and
// nonrenewable retention deadline. No execution exists merely because a
// reservation was created.
type ResumeReservation struct {
	RequestID, SuccessorExecutionID uuid.UUID
	ExpiresMillis                   int64
}

func resumeScope(r model.InteractiveResumeIntent) NativeScope {
	return NativeScope{Scope{r.SessionID, r.PredecessorExecutionID, r.OwnerID, r.TeamID, r.PredecessorFence}, r.GrantGeneration}
}
func validResume(r model.InteractiveResumeIntent) bool {
	return resumeScope(r).valid() && r.SuccessorExecutionID != uuid.Nil && r.SuccessorExecutionID != r.PredecessorExecutionID && r.CheckpointID != uuid.Nil && r.RequestID != uuid.Nil &&
		r.SegmentOrdinal > 0 && r.SegmentOrdinal < math.MaxInt64 && r.EventSequence >= 0 && r.EventSequence < math.MaxInt64 && r.CommandSequence > 0 && r.CommandSequence < math.MaxInt64 &&
		model.ValidExecutionBinding(r.Installation) && validTag(r.ReceiptTag) && validTag(r.ReservationTag) && validTag(r.NativeContentTag) && r.KeyID != "" && validTag(r.IntentTag) &&
		r.CreatedMillis > 0 && r.ExpiresMillis > r.CreatedMillis && r.ExpiresMillis-r.CreatedMillis <= maxRetention
}
func (k *Keyring) resumeTag(r model.InteractiveResumeIntent, pin model.InteractiveModelPin) string {
	if k == nil || !pin.Valid() {
		return ""
	}
	keys, ok := k.keys[r.KeyID]
	if !ok {
		return ""
	}
	return keyedTag(keys.nativeContent, struct {
		Format                                                            string
		Scope                                                             NativeScope
		SuccessorExecutionID, CheckpointID, RequestID                     uuid.UUID
		SegmentOrdinal, EventSequence, CommandSequence                    int64
		AccessEpoch                                                       uint64
		Installation, ReceiptTag, ReservationTag, NativeContentTag, KeyID string
		CreatedMillis, ExpiresMillis                                      int64
		Pin                                                               model.InteractiveModelPin
	}{"delegrove:interactive-resume-intent:v1", resumeScope(r), r.SuccessorExecutionID, r.CheckpointID, r.RequestID, r.SegmentOrdinal, r.EventSequence, r.CommandSequence, r.AccessEpoch, r.Installation, r.ReceiptTag, r.ReservationTag, r.NativeContentTag, r.KeyID, r.CreatedMillis, r.ExpiresMillis, pin})
}
func (k *Keyring) verifyResume(r model.InteractiveResumeIntent, pin model.InteractiveModelPin) bool {
	return validResume(r) && hmac.Equal([]byte(r.IntentTag), []byte(k.resumeTag(r, pin)))
}
func resumeStatus(r model.InteractiveResumeIntent) ResumeReservation {
	return ResumeReservation{r.RequestID, r.SuccessorExecutionID, r.ExpiresMillis}
}

// ReserveResumeInTransaction is only called by trusted control in the same
// locked transaction which independently requalifies the actual retained
// native and workspace AEAD candidates against a freshly authorized Git
// base. The passed evidence is not caller-provided. Check the persisted
// old terminal lineage and exact scope again before inserting any row.
// This step deliberately does not enable successor segments or workload
// admission. The eventual admission transaction must repeat qualification.
func (k *Keyring) ReserveResumeInTransaction(tx *gorm.DB, native StoppedSuspendEvidence, receipt model.InteractiveWorkspaceCheckpointProof, requestID uuid.UUID, pin model.InteractiveModelPin, epoch uint64) (ResumeReservation, error) {
	return k.resumeIntent(tx, native, receipt, requestID, pin, epoch, true)
}

// ExistingResumeInTransaction requalifies an already reserved exact
// request. It cannot create an intent if none exists.
func (k *Keyring) ExistingResumeInTransaction(tx *gorm.DB, native StoppedSuspendEvidence, receipt model.InteractiveWorkspaceCheckpointProof, requestID uuid.UUID, pin model.InteractiveModelPin, epoch uint64) (ResumeReservation, error) {
	return k.resumeIntent(tx, native, receipt, requestID, pin, epoch, false)
}
func (k *Keyring) resumeIntent(tx *gorm.DB, native StoppedSuspendEvidence, receipt model.InteractiveWorkspaceCheckpointProof, requestID uuid.UUID, pin model.InteractiveModelPin, epoch uint64, create bool) (ResumeReservation, error) {
	var zero ResumeReservation
	if k == nil || tx == nil || requestID == uuid.Nil || !native.Scope.valid() || !pin.Valid() {
		return zero, ErrDenied
	}
	s := native.Scope
	owner := model.Scope{Owner: s.Scope.OwnerID, Team: s.Scope.TeamID}
	session, e := scopedSession(tx, s.Scope.SessionID, owner, true)
	if e != nil || session.Status != model.Suspended || session.ExecutionBinding != native.Installation {
		return zero, ErrDenied
	}
	currentEpoch, e := owner.AccessEpoch(tx)
	if e != nil || currentEpoch != epoch {
		return zero, ErrDenied
	}
	var grant model.InteractiveRuntimeGrant
	if tx.Take(&grant, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND generation = ?", s.Scope.ExecutionID, s.Scope.SessionID, s.Scope.OwnerID, s.Scope.TeamID, s.Scope.Fence, s.Generation).Error != nil || grant.AccessEpoch != epoch || grant.ModelPin() != pin || grant.Installation != native.Installation {
		return zero, ErrDenied
	}
	var persisted model.InteractiveWorkspaceCheckpointProof
	if tx.Take(&persisted, "execution_id = ?", s.Scope.ExecutionID).Error != nil || persisted != receipt || receipt.SessionID != s.Scope.SessionID || receipt.OwnerID != s.Scope.OwnerID || receipt.TeamID != s.Scope.TeamID || receipt.Fence != s.Scope.Fence || receipt.GrantGeneration != s.Generation || receipt.CheckpointID != native.CheckpointID || receipt.ReservationTag != native.ReservationTag || receipt.NativeContentTag != native.NativeContentTag || receipt.TerminalDigest != native.TerminalDigest {
		return zero, ErrDenied
	}
	var execution model.Execution
	if tx.Take(&execution, "id = ? AND session_id = ? AND owner_id = ? AND team_id = ?", s.Scope.ExecutionID, s.Scope.SessionID, s.Scope.OwnerID, s.Scope.TeamID).Error != nil || execution.Status != model.Suspended || execution.FinishedAt == nil {
		return zero, ErrDenied
	}
	var lease model.WorkerLease
	if tx.Take(&lease, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ?", s.Scope.ExecutionID, s.Scope.SessionID, s.Scope.OwnerID, s.Scope.TeamID, s.Scope.Fence).Error != nil || lease.Phase != "terminal" || lease.Result != model.Suspended || lease.Binding != native.Installation {
		return zero, ErrDenied
	}
	var w model.ExecutionWorkspace
	if tx.Take(&w, "execution_id = ?", s.Scope.ExecutionID).Error != nil || w.SessionID != s.Scope.SessionID || w.OwnerID != s.Scope.OwnerID || w.TeamID != s.Scope.TeamID || w.LaunchFence != s.Scope.Fence || w.FinalizedAt == nil || w.ReclaimedAt == nil || w.SuspendReceiptTag != receipt.ReceiptTag || w.SuspendVerifiedAt == nil || w.AbortedAt != nil {
		return zero, ErrDenied
	}
	var count int64
	if tx.Model(&model.WorkerLease{}).Where("session_id = ? AND phase <> ?", s.Scope.SessionID, "terminal").Count(&count).Error != nil || count != 0 {
		return zero, ErrDenied
	}
	c, e := scopedCursor(tx, s.Scope, false)
	if e != nil || c.ExecutionID == nil || c.Ordinal != 1 {
		return zero, ErrDenied
	}
	now, e := capacity.Now(tx)
	if e != nil {
		return zero, ErrUnavailable
	}
	ms := now.UnixMilli()
	deadline := min(native.RetainUntilMillis, receipt.ExpiresMillis)
	if ms >= deadline {
		return zero, ErrDenied
	}
	var prior model.InteractiveResumeIntent
	e = tx.Take(&prior, "predecessor_execution_id = ?", s.Scope.ExecutionID).Error
	if e == nil {
		if !k.verifyResume(prior, pin) || resumeScope(prior) != s || prior.RequestID != requestID || prior.CheckpointID != native.CheckpointID || prior.ReceiptTag != receipt.ReceiptTag || prior.ReservationTag != native.ReservationTag || prior.NativeContentTag != native.NativeContentTag || prior.AccessEpoch != epoch || prior.Installation != native.Installation || prior.SegmentOrdinal != c.Ordinal || prior.EventSequence != c.LastSequence || prior.CommandSequence != c.LastCommandSequence || prior.ExpiresMillis != deadline || ms < prior.CreatedMillis || ms >= prior.ExpiresMillis {
			return zero, ErrConflict
		}
		// A pending exact successor is an idempotent preparation, not
		// permission to create another. No lease, cursor or grant may
		// already exist for it at this stage.
		if tx.Model(&model.Execution{}).Where("session_id = ? AND id NOT IN ?", s.Scope.SessionID, []uuid.UUID{s.Scope.ExecutionID, prior.SuccessorExecutionID}).Count(&count).Error != nil || count != 0 {
			return zero, ErrDenied
		}
		var pending model.Execution
		if e := tx.Take(&pending, "id = ?", prior.SuccessorExecutionID).Error; e == nil {
			if pending.SessionID != s.Scope.SessionID || pending.OwnerID == nil || *pending.OwnerID != s.Scope.OwnerID || pending.TeamID == nil || *pending.TeamID != s.Scope.TeamID || pending.Status != model.ResumePending || pending.StartedAt != nil || pending.FinishedAt != nil {
				return zero, ErrDenied
			}
		} else if !errors.Is(e, gorm.ErrRecordNotFound) {
			return zero, ErrUnavailable
		}
		if tx.Model(&model.WorkerLease{}).Where("execution_id = ?", prior.SuccessorExecutionID).Count(&count).Error != nil || count != 0 {
			return zero, ErrDenied
		}
		if tx.Model(&model.InteractiveRuntimeGrant{}).Where("execution_id = ?", prior.SuccessorExecutionID).Count(&count).Error != nil || count != 0 {
			return zero, ErrDenied
		}
		return resumeStatus(prior), nil
	}
	if !errors.Is(e, gorm.ErrRecordNotFound) {
		return zero, ErrUnavailable
	}
	if !create {
		return zero, ErrDenied
	}
	if tx.Model(&model.Execution{}).Where("session_id = ?", s.Scope.SessionID).Count(&count).Error != nil || count != 1 {
		return zero, ErrDenied
	}
	id, e := uuid.NewRandom()
	if e != nil {
		return zero, ErrUnavailable
	}
	intent := model.InteractiveResumeIntent{PredecessorExecutionID: s.Scope.ExecutionID, SuccessorExecutionID: id, SessionID: s.Scope.SessionID, OwnerID: s.Scope.OwnerID, TeamID: s.Scope.TeamID, PredecessorFence: s.Scope.Fence, GrantGeneration: s.Generation, CheckpointID: native.CheckpointID, RequestID: requestID, SegmentOrdinal: c.Ordinal, EventSequence: c.LastSequence, CommandSequence: c.LastCommandSequence, AccessEpoch: epoch, Installation: native.Installation, ReceiptTag: receipt.ReceiptTag, ReservationTag: native.ReservationTag, NativeContentTag: native.NativeContentTag, KeyID: k.active, CreatedMillis: ms, ExpiresMillis: deadline}
	intent.IntentTag = k.resumeTag(intent, pin)
	if !k.verifyResume(intent, pin) || tx.Create(&intent).Error != nil {
		return zero, ErrUnavailable
	}
	return resumeStatus(intent), nil
}
