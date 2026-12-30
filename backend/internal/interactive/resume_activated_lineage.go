package interactive

import (
	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ActivatedResumeLineage is private metadata for the exact two-segment
// currently live conversation. It is not a bearer, replay page, or
// permission to admit commands. Only an independently authenticated
// current source/runtime guard may consume it in the same transaction.
type ActivatedResumeLineage struct {
	SessionID, ExecutionID, PredecessorExecutionID, CheckpointID uuid.UUID
	Ordinal, OriginSequence, OriginCommandSequence               int64
	LastSequence, LastCommandSequence                            int64
	ActivationTag                                                string
}

func (ActivatedResumeLineage) String() string   { return "[private activated resume lineage]" }
func (ActivatedResumeLineage) GoString() string { return "[private activated resume lineage]" }

// InspectActivatedResumeLineageInTransaction checks the durable activation
// witness and exact immutable old/current segment origins, allowing only
// new monotonically scoped data in the current segment. A running session
// cannot prune either segment. It checks row ranges and coverage without
// opening current event/command content; each eventual read/admission must
// additionally authenticate that operation's exact row. This is separate
// from older single-segment and pre-import scopes.
func (k *Keyring) InspectActivatedResumeLineageInTransaction(tx *gorm.DB, live runtimegrant.RuntimeGrantPin, pin model.InteractiveModelPin) (ActivatedResumeLineage, error) {
	return k.inspectResumeLineage(tx, live, pin, resumeEvidenceLive)
}

// InspectStoppedResumeLineageInTransaction is collector-only metadata,
// not a live runtime or owner authorizer. In addition to the complete
// immutable activation and both exact cursors, the separate guard
// requires positively accepted Finish and stopped/reclaimed agent Secret.
func (k *Keyring) InspectStoppedResumeLineageInTransaction(tx *gorm.DB, stopped runtimegrant.RuntimeGrantPin, pin model.InteractiveModelPin) (ActivatedResumeLineage, error) {
	return k.inspectResumeLineage(tx, stopped, pin, resumeEvidenceStopped)
}

// InspectFinalizedResumeLineageInTransaction is retained success evidence
// for the authenticated owner. No current lease, bearer, or activity
// authorization follows from a historical finalized result.
func (k *Keyring) InspectFinalizedResumeLineageInTransaction(tx *gorm.DB, stopped runtimegrant.RuntimeGrantPin, pin model.InteractiveModelPin) (ActivatedResumeLineage, error) {
	return k.inspectResumeLineage(tx, stopped, pin, resumeEvidenceFinalized)
}

func (k *Keyring) inspectResumeLineage(tx *gorm.DB, live runtimegrant.RuntimeGrantPin, pin model.InteractiveModelPin, mode resumeActivationEvidence) (ActivatedResumeLineage, error) {
	var zero ActivatedResumeLineage
	a, e := k.checkResumeActivationProof(tx, live, pin, mode)
	if e != nil {
		return zero, ErrDenied
	}
	var intent model.InteractiveResumeIntent
	if tx.Take(&intent, "successor_execution_id = ?", a.ExecutionID).Error != nil || !k.verifyResume(intent, pin) || intent.IntentTag != a.IntentTag || intent.PredecessorExecutionID != a.PredecessorExecutionID {
		return zero, ErrDenied
	}
	old, next := resumeScope(intent).Scope, Scope(live.Binding.Scope)
	var rows []model.InteractiveCursor
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("session_id = ? OR execution_id IN ?", a.SessionID, []uuid.UUID{old.ExecutionID, next.ExecutionID}).Order("ordinal").Limit(3).Find(&rows).Error != nil || len(rows) != 2 {
		return zero, ErrDenied
	}
	first, current := rows[0], rows[1]
	exact := func(c model.InteractiveCursor, s Scope) bool {
		return c.ExecutionID != nil && *c.ExecutionID == s.ExecutionID && c.SessionID == s.SessionID && c.OwnerID == s.OwnerID && c.TeamID == s.TeamID && c.Fence == s.Fence
	}
	if !exact(first, old) || first.Ordinal != 1 || first.PredecessorExecutionID != nil || first.CheckpointID != nil || first.OriginSequence != 0 || first.OriginCommandSequence != 0 || first.ReplayFloor != 0 || first.LastSequence != a.OriginSequence || first.LastCommandSequence != a.OriginCommandSequence ||
		!exact(current, next) || current.Ordinal != a.Ordinal || current.PredecessorExecutionID == nil || *current.PredecessorExecutionID != old.ExecutionID || current.CheckpointID == nil || *current.CheckpointID != a.CheckpointID || current.OriginSequence != a.OriginSequence || current.OriginCommandSequence != a.OriginCommandSequence || current.ReplayFloor != current.OriginSequence || current.LastSequence < current.OriginSequence || current.LastSequence > sessionEventLimit || current.LastCommandSequence < current.OriginCommandSequence || current.LastCommandSequence > commandSessionLimit {
		return zero, ErrDenied
	}

	// All rows touching this session or either execution must be in
	// exactly one immutable segment. No foreign fence/scope or out of
	// range row may be hidden by a replay position.
	for _, table := range []any{&model.InteractiveEvent{}, &model.InteractiveCommand{}, &model.InteractivePermission{}} {
		var n int64
		if tx.Model(table).Where("(session_id = ? OR execution_id IN ?)", a.SessionID, []uuid.UUID{old.ExecutionID, next.ExecutionID}).
			Where("NOT (session_id = ? AND owner_id = ? AND team_id = ? AND ((execution_id = ? AND fence = ?) OR (execution_id = ? AND fence = ?)))", a.SessionID, a.OwnerID, a.TeamID, old.ExecutionID, old.Fence, next.ExecutionID, next.Fence).Count(&n).Error != nil || n != 0 {
			return zero, ErrDenied
		}
	}
	// The (session,sequence) uniqueness constraints and exact count of
	// each bounded interval imply that there are no gaps or duplicate
	// sequence positions. Running histories have no retention pruning.
	for _, q := range []struct {
		table        any
		origin, last int64
	}{
		{&model.InteractiveEvent{}, current.OriginSequence, current.LastSequence},
		{&model.InteractiveCommand{}, current.OriginCommandSequence, current.LastCommandSequence},
	} {
		var count, root, successor int64
		if tx.Model(q.table).Where("session_id = ?", a.SessionID).Count(&count).Error != nil || count != q.last ||
			tx.Model(q.table).Where("session_id = ? AND execution_id = ? AND sequence > 0 AND sequence <= ?", a.SessionID, old.ExecutionID, q.origin).Count(&root).Error != nil || root != q.origin ||
			tx.Model(q.table).Where("session_id = ? AND execution_id = ? AND sequence > ? AND sequence <= ?", a.SessionID, next.ExecutionID, q.origin, q.last).Count(&successor).Error != nil || successor != q.last-q.origin {
			return zero, ErrDenied
		}
	}
	var permissions int64
	if tx.Model(&model.InteractivePermission{}).Where("session_id = ?", a.SessionID).Count(&permissions).Error != nil || permissions > permissionSessionLimit {
		return zero, ErrDenied
	}
	bound, e := nativeLookup(tx, NativeScope{next, live.Generation})
	if e != nil || bound.LastEventSequence < current.OriginSequence || bound.LastEventSequence > current.LastSequence || (bound.Revision == 2 && bound.LastEventSequence != current.OriginSequence) {
		return zero, ErrDenied
	}
	return ActivatedResumeLineage{a.SessionID, a.ExecutionID, a.PredecessorExecutionID, a.CheckpointID, a.Ordinal, a.OriginSequence, a.OriginCommandSequence, current.LastSequence, current.LastCommandSequence, a.ActivationTag}, nil
}
