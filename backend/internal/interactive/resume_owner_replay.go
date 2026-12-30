package interactive

import (
	"context"
	"math"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
)

// ReplayActivated is the exact current owner's bounded global sequence
// replay for an independently qualified live activated successor. The
// runtime-only broker interface deliberately does not expose it. The
// caller must freshly check the owner and source before/after delivery;
// the journal independently checks both guards and both segments in
// the same locked transaction. Terminal retained replay remains separate.
func (r *ActivatedResumeMessageJournal) ReplayActivated(ctx context.Context, scope Scope, after int64, guard OwnerGuard) (ReplayPage, error) {
	var out ReplayPage
	if r == nil || r.journal == nil || r.journal.resumeActivity == nil || !scope.valid() || after < 0 || guard == nil {
		return out, ErrDenied
	}
	j := r.journal
	owner := model.Scope{Owner: scope.OwnerID, Team: scope.TeamID}
	e := j.transaction(ctx, func(tx *gorm.DB) error {
		if _, e := scopedSession(tx, scope.SessionID, owner, true); e != nil || guard(tx, owner, scope.SessionID) != nil {
			return ErrDenied
		}
		c, e := j.activityCursor(tx, scope, false)
		if e != nil || c.PredecessorExecutionID == nil {
			return ErrDenied
		}
		return j.keys.replayResumePage(tx, scope, c, after, &out)

	})
	if e != nil {
		return ReplayPage{}, e
	}
	return out, nil
}

// RetainedResumeReplayGuard is a private already authenticated historical
// owner/source guard. The journal independently checks the exact stopped
// or finalized successor and two cursors before decrypting bounded pages.
type RetainedResumeReplayGuard func(*gorm.DB) (runtimegrant.RuntimeGrantPin, model.InteractiveModelPin, error)

func (j *Journal) ReplayRetainedResume(ctx context.Context, scope Scope, after int64, finalized bool, ownerGuard OwnerGuard, qualified RetainedResumeReplayGuard) (ReplayPage, error) {
	var out ReplayPage
	if j == nil || !scope.valid() || after < 0 || ownerGuard == nil || qualified == nil {
		return out, ErrDenied
	}
	owner := model.Scope{Owner: scope.OwnerID, Team: scope.TeamID}
	e := j.transaction(ctx, func(tx *gorm.DB) error {
		if _, e := scopedSession(tx, scope.SessionID, owner, true); e != nil || ownerGuard(tx, owner, scope.SessionID) != nil {
			return ErrDenied
		}
		pin, modelPin, e := qualified(tx)
		if e != nil || Scope(pin.Binding.Scope) != scope {
			return ErrDenied
		}
		mode := resumeEvidenceStopped
		if finalized {
			mode = resumeEvidenceFinalized
		}
		lineage, e := j.keys.inspectResumeLineage(tx, pin, modelPin, mode)
		if e != nil || lineage.ExecutionID != scope.ExecutionID || lineage.SessionID != scope.SessionID {
			return ErrDenied
		}
		var c model.InteractiveCursor
		if tx.Take(&c, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ?", scope.ExecutionID, scope.SessionID, scope.OwnerID, scope.TeamID, scope.Fence).Error != nil || c.ExecutionID == nil || *c.ExecutionID != scope.ExecutionID || c.PredecessorExecutionID == nil || *c.PredecessorExecutionID != lineage.PredecessorExecutionID || c.OriginSequence != lineage.OriginSequence || c.LastSequence != lineage.LastSequence {
			return ErrDenied
		}
		return j.keys.replayResumePage(tx, scope, c, after, &out)
	})
	if e != nil {
		return ReplayPage{}, e
	}
	return out, nil
}

func (k *Keyring) replayResumePage(tx *gorm.DB, scope Scope, c model.InteractiveCursor, after int64, out *ReplayPage) error {
	var root model.InteractiveCursor
	if tx.Take(&root, "session_id = ? AND execution_id = ? AND owner_id = ? AND team_id = ? AND ordinal = 1", scope.SessionID, *c.PredecessorExecutionID, scope.OwnerID, scope.TeamID).Error != nil || root.ExecutionID == nil || root.LastSequence != c.OriginSequence || root.ReplayFloor != 0 || c.ReplayFloor != c.OriginSequence {
		return ErrDenied
	}
	old := Scope{scope.SessionID, *root.ExecutionID, scope.OwnerID, scope.TeamID, root.Fence}
	out.ReplayFloor, out.LastSequence = root.ReplayFloor, c.LastSequence
	if after > c.LastSequence {
		return ErrConflict
	}
	now, e := capacity.Now(tx)
	if e != nil {
		return ErrUnavailable
	}
	var rows []model.InteractiveEvent
	if tx.Where("session_id = ? AND owner_id = ? AND team_id = ? AND execution_id IN ? AND sequence > ?", scope.SessionID, scope.OwnerID, scope.TeamID, []uuid.UUID{old.ExecutionID, scope.ExecutionID}, after).Order("sequence").Limit(replayLimit).Find(&rows).Error != nil {
		return ErrUnavailable
	}
	next := after
	for _, row := range rows {
		if next == math.MaxInt64 || row.Sequence != next+1 || row.Sequence > c.LastSequence {
			return ErrUnavailable
		}
		want := scope
		if row.Sequence <= c.OriginSequence {
			want = old
		}
		record, e := fromModel(row)
		if e != nil || record.Scope != want {
			return ErrDenied
		}
		if now.UnixMilli() >= record.ExpiresMillis {
			out.Items = nil
			out.Gap = true
			return nil
		}
		event, e := k.Open(want, record, now)
		if e != nil {
			return e
		}
		out.Items = append(out.Items, ReplayItem{row.Sequence, event})
		next = row.Sequence
	}
	if len(rows) < replayLimit && next != c.LastSequence {
		return ErrUnavailable
	}
	return nil
}

// GetRetainedResumeMessageStatus only reconciles an already acknowledged
// current successor message under the same retained history proof. No
// pending operation is renewed or dispatched, and prior IDs stay scoped.
func (j *Journal) GetRetainedResumeMessageStatus(ctx context.Context, scope Scope, id uuid.UUID, finalized bool, ownerGuard OwnerGuard, qualified RetainedResumeReplayGuard) (MessageStatus, error) {
	var out MessageStatus
	if j == nil || !scope.valid() || id == uuid.Nil || ownerGuard == nil || qualified == nil {
		return out, ErrDenied
	}
	owner := model.Scope{Owner: scope.OwnerID, Team: scope.TeamID}
	e := j.transaction(ctx, func(tx *gorm.DB) error {
		if _, e := scopedSession(tx, scope.SessionID, owner, true); e != nil || ownerGuard(tx, owner, scope.SessionID) != nil {
			return ErrDenied
		}
		pin, modelPin, e := qualified(tx)
		if e != nil || Scope(pin.Binding.Scope) != scope {
			return ErrDenied
		}
		mode := resumeEvidenceStopped
		if finalized {
			mode = resumeEvidenceFinalized
		}
		lineage, e := j.keys.inspectResumeLineage(tx, pin, modelPin, mode)
		if e != nil {
			return ErrDenied
		}
		var row model.InteractiveCommand
		if tx.Take(&row, "session_id = ? AND id = ? AND owner_id = ? AND team_id = ? AND execution_id = ? AND fence = ?", scope.SessionID, id, scope.OwnerID, scope.TeamID, scope.ExecutionID, scope.Fence).Error != nil || commandScope(row) != scope || !validCommand(row) || row.Kind != messageKind || row.State != "acknowledged" || row.Sequence <= lineage.OriginCommandSequence || row.Sequence > lineage.LastCommandSequence {
			return ErrDenied
		}
		now, e := capacity.Now(tx)
		if e != nil || now.UnixMilli() >= row.RetainUntilMillis {
			return ErrDenied
		}
		out = messageStatus(row, now)
		return nil
	})
	if e != nil {
		return MessageStatus{}, e
	}
	return out, nil
}
