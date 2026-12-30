package api

import (
	"errors"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// Cancel a positively stopped logical session without rewriting historical
// suspended execution receipts or touching retained encrypted checkpoint data.
// This native bound action already holds the global access-policy lock from
// the current scoped membership check, shared with resume admission and claim.
// The API role uses only nonsecret lifecycle rows, never private journal data.
func cancelRetainedSession(tx *gorm.DB, s model.Session, scope model.Scope, conflict func() error) error {
	if scope.Local() || !scope.Owns(&s) || s.Status != model.Suspended || s.RunnerMode != "shared" || s.ExecutionAdapter != model.WorkspaceAdapter || !model.ValidExecutionBinding(s.ExecutionBinding) {
		return conflict()
	}
	fresh := func() *gorm.DB { return tx.Session(&gorm.Session{NewDB: true}) }
	var rows []model.Execution
	if e := fresh().Where("session_id=?", s.ID).Limit(3).Find(&rows).Error; e != nil {
		return e
	}
	if len(rows) < 1 || len(rows) > 2 {
		return conflict()
	}
	var old, pending *model.Execution
	for i := range rows {
		x := &rows[i]
		if x.OwnerID == nil || *x.OwnerID != scope.Owner || x.TeamID == nil || *x.TeamID != scope.Team {
			return conflict()
		}
		switch x.Status {
		case model.Suspended:
			if old != nil || x.StartedAt == nil || x.FinishedAt == nil {
				return conflict()
			}
			old = x
		case model.ResumePending:
			if pending != nil || x.StartedAt != nil || x.FinishedAt != nil {
				return conflict()
			}
			pending = x
		default:
			return conflict()
		}
	}
	if old == nil {
		return conflict()
	}
	var l model.WorkerLease
	if e := fresh().Take(&l, "execution_id=? AND session_id=? AND owner_id=? AND team_id=?", old.ID, s.ID, scope.Owner, scope.Team).Error; e != nil {
		if errors.Is(e, gorm.ErrRecordNotFound) {
			return conflict()
		}
		return e
	}
	if l.Phase != "terminal" || l.Result != model.Suspended || l.Binding != s.ExecutionBinding || l.Adapter != model.WorkspaceAdapter || l.Fence < 1 {
		return conflict()
	}
	var w model.ExecutionWorkspace
	if e := fresh().Select("execution_id", "session_id", "owner_id", "team_id", "binding", "launch_fence", "launch_holder_id", "suspend_verified_at", "suspend_receipt_tag", "reclaimed_at", "reclaim_proof_digest", "finalized_at", "aborted_at").Take(&w, "execution_id=? AND session_id=? AND owner_id=? AND team_id=?", old.ID, s.ID, scope.Owner, scope.Team).Error; e != nil {
		if errors.Is(e, gorm.ErrRecordNotFound) {
			return conflict()
		}
		return e
	}
	if w.Binding != l.Binding || w.LaunchFence != l.Fence || w.LaunchHolderID != l.HolderID || w.SuspendVerifiedAt == nil || len(w.SuspendReceiptTag) != 64 || w.ReclaimedAt == nil || len(w.ReclaimProofDigest) != 64 || w.FinalizedAt == nil || w.AbortedAt != nil {
		return conflict()
	}
	var usage model.ExecutionUsage
	if e := fresh().Select("execution_id", "session_id", "owner_id", "team_id", "outcome", "end_reason", "allocated_micros").Take(&usage, "execution_id=? AND session_id=? AND owner_id=? AND team_id=?", old.ID, s.ID, scope.Owner, scope.Team).Error; e != nil {
		if errors.Is(e, gorm.ErrRecordNotFound) {
			return conflict()
		}
		return e
	}
	if usage.Outcome != model.Suspended || usage.EndReason != model.UsageSuspended || usage.AllocatedMicros == nil {
		return conflict()
	}
	var active int64
	if e := fresh().Model(&model.WorkerLease{}).Where("session_id=? AND phase<>?", s.ID, "terminal").Count(&active).Error; e != nil {
		return e
	}
	if active != 0 {
		return conflict()
	}
	now, e := capacity.Now(fresh())
	if e != nil {
		return e
	}
	if pending != nil {
		// Pending preparation was never admitted or allocated. Keep the
		// immutable intent and an explicit terminal abandonment marker, but no
		// usage receipt, new grant or submission-rate charge.
		if e = fresh().Model(&model.WorkerLease{}).Where("execution_id=?", pending.ID).Count(&active).Error; e != nil {
			return e
		}
		if active != 0 {
			return conflict()
		}
		result := fresh().Model(&model.Execution{}).Where("id=? AND session_id=? AND status=? AND started_at IS NULL AND finished_at IS NULL", pending.ID, s.ID, model.ResumePending).Updates(map[string]any{"status": model.ResumeAbandoned, "finished_at": now})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return conflict()
		}
	}
	result := fresh().Model(&model.Session{}).Where("id=? AND status=?", s.ID, model.Suspended).Updates(map[string]any{"status": model.Cancelled, "queue_reason": ""})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return conflict()
	}
	return model.Event(fresh(), s.ID, old.ID, "status", "Suspended session cancelled; no compute reserved")
}
