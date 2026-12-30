package leaseworker

import (
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

const waitingResumeSupport = "Waiting for qualified resume restore support"
const unqualifiedResume = "Resume authorization unavailable; no runner started"
const expiredResume = "Resume checkpoint or authorization expired; no runner started"

// A restore-enabled installation needs the immutable, control-authored
// admission as well as positive stopped and reclaimed predecessor evidence.
// This is only the worker's nonsecret preclaim gate, not authority to read
// checkpoint contents or issue a grant. The controller independently checks
// exact retained/native/source/model evidence before delivering any input.
// The caller holds AccessPolicy and the logical session lock; all allocations
// still use the ordinary fair scheduler and quota reservation transaction.
func qualifyResumeClaim(tx *gorm.DB, session model.Session, x model.Execution, scope model.Scope, binding string, now time.Time) (bool, string, error) {
	fresh := func() *gorm.DB { return tx.Session(&gorm.Session{NewDB: true}) }
	var pin model.WorkspaceResumeAdmission
	if err := fresh().Take(&pin, "execution_id = ?", x.ID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return false, unqualifiedResume, nil
		}
		return false, "", err
	}
	if pin.SessionID != session.ID || pin.OwnerID != scope.Owner || pin.TeamID != scope.Team || pin.Installation != binding || pin.PredecessorExecutionID == x.ID || pin.PredecessorFence < 1 || pin.CheckpointID == uuid.Nil || pin.CreatedAt.IsZero() || !pin.CreatedAt.Equal(x.CreatedAt) || pin.CreatedAt.After(now) || x.StartedAt != nil || x.FinishedAt != nil {
		return false, unqualifiedResume, nil
	}
	epoch, e := scope.AccessEpoch(fresh())
	if e != nil {
		return false, "", e
	}
	if pin.ExpiresMillis <= now.UnixMilli() || epoch != pin.AccessEpoch {
		return false, expiredResume, nil
	}
	var old model.Execution
	if e = fresh().Take(&old, "id=? AND session_id=? AND owner_id=? AND team_id=?", pin.PredecessorExecutionID, session.ID, scope.Owner, scope.Team).Error; e != nil {
		if errors.Is(e, gorm.ErrRecordNotFound) {
			return false, unqualifiedResume, nil
		}
		return false, "", e
	}
	if old.Status != model.Suspended || old.StartedAt == nil || old.FinishedAt == nil || old.FinishedAt.After(pin.CreatedAt) {
		return false, unqualifiedResume, nil
	}
	var lease model.WorkerLease
	if e = fresh().Take(&lease, "execution_id=? AND session_id=? AND owner_id=? AND team_id=?", old.ID, session.ID, scope.Owner, scope.Team).Error; e != nil {
		if errors.Is(e, gorm.ErrRecordNotFound) {
			return false, unqualifiedResume, nil
		}
		return false, "", e
	}
	if lease.Fence != pin.PredecessorFence || lease.Binding != binding || lease.Adapter != model.WorkspaceAdapter || lease.Phase != Terminal || lease.Result != model.Suspended {
		return false, unqualifiedResume, nil
	}
	var active int64
	if e = fresh().Model(&model.WorkerLease{}).Where("session_id=? AND phase<>?", session.ID, Terminal).Count(&active).Error; e != nil {
		return false, "", e
	}
	if active != 0 {
		return false, unqualifiedResume, nil
	}
	var w model.ExecutionWorkspace
	if e = fresh().Take(&w, "execution_id=? AND session_id=? AND owner_id=? AND team_id=?", old.ID, session.ID, scope.Owner, scope.Team).Error; e != nil {
		if errors.Is(e, gorm.ErrRecordNotFound) {
			return false, unqualifiedResume, nil
		}
		return false, "", e
	}
	if w.LaunchFence != pin.PredecessorFence || w.LaunchHolderID != lease.HolderID || w.Binding != binding || w.AccessRevision != epoch || w.SuspendVerifiedAt == nil || w.ReclaimRequestedAt == nil || w.ReclaimedAt == nil || w.FinalizedAt == nil || w.AbortedAt != nil || len(w.ReclaimProofDigest) != 64 || len(w.SuspendReceiptTag) != 64 {
		return false, unqualifiedResume, nil
	}
	var receipt model.InteractiveWorkspaceCheckpointProof
	if e = fresh().Take(&receipt, "execution_id=? AND session_id=? AND owner_id=? AND team_id=?", old.ID, session.ID, scope.Owner, scope.Team).Error; e != nil {
		if errors.Is(e, gorm.ErrRecordNotFound) {
			return false, unqualifiedResume, nil
		}
		return false, "", e
	}
	if receipt.Fence != pin.PredecessorFence || receipt.CheckpointID != pin.CheckpointID || receipt.ReceiptTag != w.SuspendReceiptTag || receipt.CollectorDigest != w.CollectorDigest || receipt.ExpiresMillis < pin.ExpiresMillis {
		return false, unqualifiedResume, nil
	}
	return true, "", nil
}
