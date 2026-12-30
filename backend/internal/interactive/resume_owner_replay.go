package interactive

import (
	"context"
	"math"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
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
			event, e := j.keys.Open(want, record, now)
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
	})
	if e != nil {
		return ReplayPage{}, e
	}
	return out, nil
}
