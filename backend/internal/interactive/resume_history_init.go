package interactive

import (
	"math"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ResumeHistoryInitialization is private control lineage metadata. It
// does not expose a native identifier, anchor, old prompt or grant and
// cannot itself admit a new command. Ordinary single-segment journal
// lookups remain fail-closed after this insertion.
type ResumeHistoryInitialization struct {
	SessionID, ExecutionID, PredecessorExecutionID, CheckpointID uuid.UUID
	Ordinal, OriginSequence, OriginCommandSequence               int64
	ImportTag                                                    string
}

func (ResumeHistoryInitialization) String() string   { return "[private initialized resume history]" }
func (ResumeHistoryInitialization) GoString() string { return "[private initialized resume history]" }

func (k *Keyring) resumeInitializationIntent(tx *gorm.DB, d model.InteractiveResumeDelivery, s model.InteractiveResumeDeliverySent, p model.InteractiveResumeImportProof, live runtimegrant.RuntimeGrantPin, pin model.InteractiveModelPin) (model.InteractiveResumeIntent, NativeScope, error) {
	var zero model.InteractiveResumeIntent
	if k.CheckNativeResumeImportProofInTransaction(tx, d, s, p, live, pin) != nil {
		return zero, NativeScope{}, ErrDenied
	}
	now, e := capacity.Now(tx)
	if e != nil || checkLiveScope(tx, Scope(live.Binding.Scope), now) != nil {
		return zero, NativeScope{}, ErrDenied
	}
	var intent model.InteractiveResumeIntent
	if tx.Take(&intent, "predecessor_execution_id = ? AND successor_execution_id = ?", d.PredecessorExecutionID, d.ExecutionID).Error != nil || !k.verifyResume(intent, pin) || intent.SessionID != d.SessionID || intent.OwnerID != d.OwnerID || intent.TeamID != d.TeamID || intent.CheckpointID != d.CheckpointID || intent.IntentTag != d.IntentTag || intent.NativeContentTag != d.NativeContentTag || intent.AccessEpoch != live.Binding.AccessEpoch || intent.Installation != live.Binding.Installation || intent.SegmentOrdinal != 1 || intent.EventSequence < 0 || intent.EventSequence == math.MaxInt64 || intent.CommandSequence < 1 || intent.CommandSequence == math.MaxInt64 || now.UnixMilli() >= intent.ExpiresMillis {
		return zero, NativeScope{}, ErrDenied
	}
	old := resumeScope(intent)
	var previous model.Execution
	if tx.Take(&previous, "id = ? AND session_id = ? AND owner_id = ? AND team_id = ?", old.Scope.ExecutionID, old.Scope.SessionID, old.Scope.OwnerID, old.Scope.TeamID).Error != nil || previous.Status != model.Suspended || previous.FinishedAt == nil {
		return zero, NativeScope{}, ErrDenied
	}
	var lease model.WorkerLease
	if tx.Take(&lease, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ?", old.Scope.ExecutionID, old.Scope.SessionID, old.Scope.OwnerID, old.Scope.TeamID, old.Scope.Fence).Error != nil || lease.Phase != "terminal" || lease.Result != model.Suspended || lease.Binding != intent.Installation {
		return zero, NativeScope{}, ErrDenied
	}
	return intent, old, nil
}

// InitializeNativeResumeHistoryInTransaction requires the independently
// authenticated exact live successor, retained predecessor and positive
// import proof in the caller's current locked transaction. It creates
// precisely one successor segment and encrypted native binding in that
// transaction. It is intentionally not an installed API/worker action.
// A later distinct post-initialization authorization must qualify both
// segments before enabling any new journal or inference activity.
func (k *Keyring) InitializeNativeResumeHistoryInTransaction(tx *gorm.DB, native StoppedSuspendEvidence, d model.InteractiveResumeDelivery, s model.InteractiveResumeDeliverySent, p model.InteractiveResumeImportProof, live runtimegrant.RuntimeGrantPin, pin model.InteractiveModelPin) (ResumeHistoryInitialization, error) {
	var zero ResumeHistoryInitialization
	intent, old, e := k.resumeInitializationIntent(tx, d, s, p, live, pin)
	if e != nil || native.Scope != old || native.CheckpointID != intent.CheckpointID || native.NativeContentTag != intent.NativeContentTag || native.ReservationTag != intent.ReservationTag || native.Installation != intent.Installation {
		return zero, ErrDenied
	}
	c, e := scopedCursor(tx, old.Scope, false)
	if e != nil || c.Ordinal != intent.SegmentOrdinal || c.LastSequence != intent.EventSequence || c.LastCommandSequence != intent.CommandSequence {
		return zero, ErrDenied
	}
	n, e := nativeLookup(tx, old)
	if e != nil || n.State != "bound" || n.LastEventSequence != intent.EventSequence {
		return zero, ErrDenied
	}
	payload, e := k.openNative(n, old)
	if e != nil || payload.Anchor == "" {
		return zero, ErrDenied
	}
	current := NativeScope{Scope(live.Binding.Scope), live.Generation}
	if e = resumeInitializationNoActivity(tx, current.Scope, true); e != nil {
		return zero, e
	}
	now, e := capacity.Now(tx)
	if e != nil {
		return zero, ErrUnavailable
	}
	id, predecessor, checkpoint := current.Scope.ExecutionID, old.Scope.ExecutionID, intent.CheckpointID
	next := model.InteractiveCursor{ExecutionID: &id, SessionID: current.Scope.SessionID, OwnerID: current.Scope.OwnerID, TeamID: current.Scope.TeamID, Fence: current.Scope.Fence, Ordinal: c.Ordinal + 1, PredecessorExecutionID: &predecessor, CheckpointID: &checkpoint, OriginSequence: c.LastSequence, ReplayFloor: c.LastSequence, LastSequence: c.LastSequence, OriginCommandSequence: c.LastCommandSequence, LastCommandSequence: c.LastCommandSequence}
	bound := model.InteractiveNativeSession{ExecutionID: id, SessionID: current.Scope.SessionID, OwnerID: current.Scope.OwnerID, TeamID: current.Scope.TeamID, Fence: current.Scope.Fence, GrantGeneration: current.Generation, CreationID: d.DeliveryID, State: "bound", Revision: 2, LastEventSequence: next.OriginSequence, CreatedMillis: now.UnixMilli(), RetainUntilMillis: now.UnixMilli() + maxRetention}
	bound, e = k.sealNative(bound, payload)
	if e != nil {
		return zero, e
	}
	defer clear(bound.Ciphertext)
	if tx.Create(&next).Error != nil || tx.Create(&bound).Error != nil {
		return zero, ErrUnavailable
	}
	return k.InspectNativeResumeInitializationInTransaction(tx, d, s, p, live, pin)
}

// resumeInitializationNoActivity ensures neither the predecessor proof
// nor the new cursor can be confused with ordinary admitted operations.
func resumeInitializationNoActivity(tx *gorm.DB, scope Scope, before bool) error {
	tables := []any{&model.InteractiveCommand{}, &model.InteractiveEvent{}, &model.InteractivePermission{}, &model.InferenceAttempt{}, &model.InteractiveFinish{}, &model.InteractiveFinishProof{}, &model.InteractiveSuspendIntent{}, &model.InteractiveSuspendStopProof{}, &model.InteractiveNativeCheckpoint{}, &model.InteractiveWorkspaceCheckpointProof{}}
	if before {
		tables = append(tables, &model.InteractiveCursor{}, &model.InteractiveNativeSession{}, &model.InteractiveResumeActivationProof{})
	}
	for _, table := range tables {
		var n int64
		if tx.Model(table).Where("execution_id = ?", scope.ExecutionID).Count(&n).Error != nil || n != 0 {
			return ErrDenied
		}
	}
	return nil
}

// InspectNativeResumeInitializationInTransaction independently reconstructs
// the exact root + new immutable segment and new encrypted native binding,
// accepting only the initial no-activity state. It is not a general
// multi-segment replay lookup or an authorization to use the runtime.
func (k *Keyring) InspectNativeResumeInitializationInTransaction(tx *gorm.DB, d model.InteractiveResumeDelivery, s model.InteractiveResumeDeliverySent, p model.InteractiveResumeImportProof, live runtimegrant.RuntimeGrantPin, pin model.InteractiveModelPin) (ResumeHistoryInitialization, error) {
	var zero ResumeHistoryInitialization
	intent, old, e := k.resumeInitializationIntent(tx, d, s, p, live, pin)
	if e != nil {
		return zero, e
	}
	current := NativeScope{Scope(live.Binding.Scope), live.Generation}
	if resumeInitializationNoActivity(tx, current.Scope, false) != nil {
		return zero, ErrDenied
	}
	var rows []model.InteractiveCursor
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("session_id = ?", intent.SessionID).Order("ordinal").Limit(3).Find(&rows).Error != nil || len(rows) != 2 {
		return zero, ErrDenied
	}
	first, next := rows[0], rows[1]
	exact := func(c model.InteractiveCursor, scope Scope) bool {
		return c.ExecutionID != nil && *c.ExecutionID == scope.ExecutionID && c.SessionID == scope.SessionID && c.OwnerID == scope.OwnerID && c.TeamID == scope.TeamID && c.Fence == scope.Fence
	}
	if !exact(first, old.Scope) || first.Ordinal != 1 || first.PredecessorExecutionID != nil || first.CheckpointID != nil || first.OriginSequence != 0 || first.OriginCommandSequence != 0 || first.LastSequence != intent.EventSequence || first.LastCommandSequence != intent.CommandSequence || first.ReplayFloor < 0 || first.ReplayFloor > first.LastSequence {
		return zero, ErrDenied
	}
	if !exact(next, current.Scope) || next.Ordinal != first.Ordinal+1 || next.PredecessorExecutionID == nil || *next.PredecessorExecutionID != old.Scope.ExecutionID || next.CheckpointID == nil || *next.CheckpointID != intent.CheckpointID || next.OriginSequence != first.LastSequence || next.ReplayFloor != next.OriginSequence || next.LastSequence != next.OriginSequence || next.OriginCommandSequence != first.LastCommandSequence || next.LastCommandSequence != next.OriginCommandSequence {
		return zero, ErrDenied
	}
	original, e := nativeLookup(tx, old)
	if e != nil || original.State != "bound" || original.LastEventSequence != first.LastSequence {
		return zero, ErrDenied
	}
	before, e := k.openNative(original, old)
	if e != nil || before.Anchor == "" {
		return zero, ErrDenied
	}
	bound, e := nativeLookup(tx, current)
	if e != nil || bound.State != "bound" || bound.CreationID != d.DeliveryID || bound.Revision != 2 || bound.AdvanceTag != "" || bound.LastEventSequence != next.OriginSequence {
		return zero, ErrDenied
	}
	after, e := k.openNative(bound, current)
	if e != nil || after != before {
		return zero, ErrDenied
	}
	return ResumeHistoryInitialization{current.Scope.SessionID, current.Scope.ExecutionID, old.Scope.ExecutionID, intent.CheckpointID, next.Ordinal, next.OriginSequence, next.OriginCommandSequence, p.ImportTag}, nil
}
