package interactive

import (
	"context"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ActivatedResumeActivityGuard is supplied only by trusted control that
// independently authenticates the exact ongoing successor and source
// before the operation and rechecks the full local authorization under
// this transaction. It is not a request option or an owner/runtime claim.
// The distinct operation-specific owner/runtime guard is still required.
type ActivatedResumeActivityGuard func(*gorm.DB) (runtimegrant.RuntimeGrantPin, model.InteractiveModelPin, error)

// ActivatedResumeMessageJournal exposes only current-segment message
// and completed-text, existing native anchor and settled finish operations.
// No initial submission, native creation, pruning or model authority
// is exposed; owner replay and permission decisions are separately guarded.
// This remains a private, unmounted data primitive.
type ActivatedResumeMessageJournal struct{ journal *Journal }

func NewActivatedResumeMessageJournal(db *gorm.DB, keys *Keyring, guard ActivatedResumeActivityGuard) (*ActivatedResumeMessageJournal, error) {
	if guard == nil {
		return nil, ErrDenied
	}
	j, e := NewJournal(db, keys)
	if e != nil {
		return nil, e
	}
	j.resumeActivity = guard
	return &ActivatedResumeMessageJournal{journal: j}, nil
}

func (r *ActivatedResumeMessageJournal) AdmitMessage(ctx context.Context, guard MessageOwnerGuard, id uuid.UUID, text string) (MessageStatus, error) {
	return r.journal.AdmitMessage(ctx, guard, id, text)
}
func (r *ActivatedResumeMessageJournal) ClaimMessage(ctx context.Context, guard LiveGuard) (*MessageDelivery, error) {
	return r.journal.ClaimMessage(ctx, guard)
}
func (r *ActivatedResumeMessageJournal) ClaimedMessage(ctx context.Context, guard LiveGuard) (*ClaimedMessageRef, error) {
	return r.journal.ClaimedMessage(ctx, guard)
}
func (r *ActivatedResumeMessageJournal) ObserveMessageAdmission(ctx context.Context, guard LiveGuard, id uuid.UUID, observedID, text string) (MessageStatus, error) {
	return r.journal.ObserveMessageAdmission(ctx, guard, id, observedID, text)
}
func (r *ActivatedResumeMessageJournal) GetMessageStatus(ctx context.Context, scope Scope, id uuid.UUID, guard OwnerGuard) (MessageStatus, error) {
	return r.journal.GetMessageStatus(ctx, scope, id, guard)
}
func (r *ActivatedResumeMessageJournal) CheckMessageClaim(ctx context.Context, guard LiveGuard, id uuid.UUID) error {
	return r.journal.CheckClaim(ctx, guard, id, "message")
}
func (r *ActivatedResumeMessageJournal) AppendCompleted(ctx context.Context, guard LiveGuard, source string, parts []string, canaries [][]byte) (AppendResult, error) {
	return r.journal.AppendCompleted(ctx, guard, source, parts, canaries)
}

// Ordinary methods continue to use their existing single-segment lookup.
// Only the expressly constructed resumed message journal may use the
// validated successor cursor. It is never implicitly created or reset.
func (j *Journal) activityCursor(tx *gorm.DB, scope Scope, create bool) (model.InteractiveCursor, error) {
	if j.resumeActivity == nil {
		return scopedCursor(tx, scope, create)
	}
	var zero model.InteractiveCursor
	live, pin, e := j.resumeActivity(tx)
	if e != nil || Scope(live.Binding.Scope) != scope {
		return zero, ErrDenied
	}
	lineage, e := j.keys.InspectActivatedResumeLineageInTransaction(tx, live, pin)
	if e != nil || lineage.ExecutionID != scope.ExecutionID || lineage.SessionID != scope.SessionID {
		return zero, ErrDenied
	}
	var c model.InteractiveCursor
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&c, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ?", scope.ExecutionID, scope.SessionID, scope.OwnerID, scope.TeamID, scope.Fence).Error != nil ||
		c.ExecutionID == nil || *c.ExecutionID != scope.ExecutionID || c.Ordinal != lineage.Ordinal || c.PredecessorExecutionID == nil || *c.PredecessorExecutionID != lineage.PredecessorExecutionID || c.CheckpointID == nil || *c.CheckpointID != lineage.CheckpointID || c.OriginSequence != lineage.OriginSequence || c.OriginCommandSequence != lineage.OriginCommandSequence || c.ReplayFloor != lineage.OriginSequence || c.LastSequence != lineage.LastSequence || c.LastCommandSequence != lineage.LastCommandSequence {
		return zero, ErrDenied
	}
	return c, nil
}

// An imported native history can still contain previously observed
// assistant source IDs. Even though source tags are execution-scoped,
// the resumed segment must never append a prior source again. Reject,
// rather than report an old sequence as a new successor admission.
func (j *Journal) rejectPredecessorEventSource(tx *gorm.DB, scope Scope, c model.InteractiveCursor, source string) error {
	if c.PredecessorExecutionID == nil || c.Ordinal != 2 {
		return ErrDenied
	}
	var root model.InteractiveCursor
	if tx.Take(&root, "session_id = ? AND execution_id = ? AND owner_id = ? AND team_id = ? AND ordinal = 1", scope.SessionID, *c.PredecessorExecutionID, scope.OwnerID, scope.TeamID).Error != nil || root.ExecutionID == nil || root.Fence <= 0 {
		return ErrDenied
	}
	old := Scope{scope.SessionID, *root.ExecutionID, scope.OwnerID, scope.TeamID, root.Fence}
	tags, e := j.keys.SourceTags(old, source)
	if e != nil {
		return ErrDenied
	}
	values := make([]string, 0, len(tags))
	for _, tag := range tags {
		values = append(values, tag.Value)
	}
	var n int64
	if tx.Model(&model.InteractiveEvent{}).Where("session_id = ? AND execution_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND source_tag IN ?", old.SessionID, old.ExecutionID, old.OwnerID, old.TeamID, old.Fence, values).Count(&n).Error != nil {
		return ErrUnavailable
	}
	if n != 0 {
		return ErrConflict
	}
	return nil
}

// The ordinary suspend gate intentionally freezes the whole session.
// Once exact activated lineage has been checked under this same lock,
// only its one positively qualified historical predecessor reservation
// may remain; any current/foreign reservation still freezes activity.
// Do not delete, renew or ignore the old reservation in ordinary paths.
func (j *Journal) activityAllowsNew(tx *gorm.DB, scope Scope, c model.InteractiveCursor) error {
	if e := j.activitySuspendAllows(tx, scope, c); e != nil {
		return e
	}
	return finishAllowsCurrentActivity(tx, scope)
}
func (j *Journal) activitySuspendAllows(tx *gorm.DB, scope Scope, c model.InteractiveCursor) error {
	if j.resumeActivity == nil {
		return suspendAllowsActivity(tx, scope)
	}
	if c.Ordinal != 2 || c.PredecessorExecutionID == nil || c.CheckpointID == nil {
		return ErrDenied
	}
	var grant model.InteractiveRuntimeGrant
	var intent model.InteractiveResumeIntent
	var suspends []model.InteractiveSuspendIntent
	if tx.Take(&grant, "execution_id = ?", scope.ExecutionID).Error != nil ||
		tx.Take(&intent, "successor_execution_id = ? AND predecessor_execution_id = ?", scope.ExecutionID, *c.PredecessorExecutionID).Error != nil || !j.keys.verifyResume(intent, grant.ModelPin()) || intent.CheckpointID != *c.CheckpointID ||
		tx.Where("session_id = ? OR execution_id IN ?", scope.SessionID, []uuid.UUID{scope.ExecutionID, *c.PredecessorExecutionID}).Limit(2).Find(&suspends).Error != nil || len(suspends) != 1 {
		return ErrDenied
	}
	old := suspends[0]
	if suspendScope(old) != resumeScope(intent) || old.CheckpointID != intent.CheckpointID || old.IntentTag != intent.ReservationTag || old.EventSequence != c.OriginSequence || old.CommandSequence != c.OriginCommandSequence || !j.keys.verifySuspend(old, grant.ModelPin()) {
		return ErrDenied
	}
	return nil
}

// The positively imported binding is read only after the current
// activated workload guard; initial creation and initial-anchor paths
// remain excluded. Subsequent advance requires the exact bound runtime,
// ordered successor receipts and independent settled source observation.
func (r *ActivatedResumeMessageJournal) NativeSession(ctx context.Context, guard NativeGuard) (*NativeSessionView, error) {
	return r.journal.NativeSession(ctx, guard)
}
func (r *ActivatedResumeMessageJournal) BoundNativeGuard(guard NativeGuard, runtimeID string) LiveGuard {
	return r.journal.BoundNativeGuard(guard, runtimeID, true)
}
func (r *ActivatedResumeMessageJournal) AdvanceBoundNativeAnchor(ctx context.Context, guard NativeGuard, runtimeID string, advance NativeAdvance) (NativeSessionView, error) {
	return r.journal.AdvanceBoundNativeAnchor(ctx, guard, runtimeID, advance)
}
func (r *ActivatedResumeMessageJournal) ProbeFinish(ctx context.Context, guard NativeGuard, runtimeID string) (*FinishProbe, error) {
	return r.journal.ProbeFinish(ctx, guard, runtimeID)
}
func (r *ActivatedResumeMessageJournal) ObserveIdle(ctx context.Context, guard NativeGuard, runtimeID string, ch FinishChallenge) (FinishStatus, error) {
	return r.journal.ObserveIdle(ctx, guard, runtimeID, ch)
}
func (r *ActivatedResumeMessageJournal) AcceptFinish(ctx context.Context, guard NativeGuard, runtimeID string, ch FinishChallenge, readyID, id uuid.UUID) (FinishStatus, error) {
	return r.journal.AcceptFinish(ctx, guard, runtimeID, ch, readyID, id)
}
func (r *ActivatedResumeMessageJournal) ReadFinishStatus(ctx context.Context, guard MessageOwnerGuard) (*FinishStatus, error) {
	return r.journal.ReadFinishStatus(ctx, guard)
}
func (r *ActivatedResumeMessageJournal) RequestFinish(ctx context.Context, guard MessageOwnerGuard, readyID, id uuid.UUID) (FinishStatus, error) {
	return r.journal.RequestFinish(ctx, guard, readyID, id)
}

// Imported historical permission identities cannot be registered again
// under the successor's new scoped tag. Require a genuinely new pending
// native read request before any owner can authorize a one-time decision.
func (j *Journal) rejectPredecessorPermissionSource(tx *gorm.DB, scope Scope, c model.InteractiveCursor, runtimeID string) error {
	if c.PredecessorExecutionID == nil || c.Ordinal != 2 {
		return ErrDenied
	}
	var root model.InteractiveCursor
	if tx.Take(&root, "session_id = ? AND execution_id = ? AND owner_id = ? AND team_id = ? AND ordinal = 1", scope.SessionID, *c.PredecessorExecutionID, scope.OwnerID, scope.TeamID).Error != nil || root.ExecutionID == nil || root.Fence <= 0 {
		return ErrDenied
	}
	old := Scope{scope.SessionID, *root.ExecutionID, scope.OwnerID, scope.TeamID, root.Fence}
	tags, e := j.keys.permissionSourceTags(old, runtimeID)
	if e != nil {
		return ErrDenied
	}
	values := make([]string, 0, len(tags))
	for _, tag := range tags {
		values = append(values, tag.Value)
	}
	var n int64
	if tx.Model(&model.InteractivePermission{}).Where("session_id = ? AND execution_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND source_tag IN ?", old.SessionID, old.ExecutionID, old.OwnerID, old.TeamID, old.Fence, values).Count(&n).Error != nil {
		return ErrUnavailable
	}
	if n != 0 {
		return ErrConflict
	}
	return nil
}

func (r *ActivatedResumeMessageJournal) RegisterReadPermission(ctx context.Context, guard LiveGuard, p ReadPermission, canaries [][]byte) (PermissionView, error) {
	return r.journal.RegisterReadPermission(ctx, guard, p, canaries)
}
func (r *ActivatedResumeMessageJournal) GetReadPermission(ctx context.Context, guard MessageOwnerGuard, id uuid.UUID, canaries [][]byte) (PermissionView, error) {
	return r.journal.GetReadPermission(ctx, guard, id, canaries)
}
func (r *ActivatedResumeMessageJournal) ListPendingReadPermissions(ctx context.Context, guard MessageOwnerGuard, canaries [][]byte) ([]PermissionView, error) {
	return r.journal.ListPendingReadPermissions(ctx, guard, canaries)
}
func (r *ActivatedResumeMessageJournal) AdmitPermissionDecision(ctx context.Context, guard MessageOwnerGuard, permissionID, id uuid.UUID, decision string, canaries [][]byte) (MessageStatus, error) {
	return r.journal.AdmitPermissionDecision(ctx, guard, permissionID, id, decision, canaries)
}
func (r *ActivatedResumeMessageJournal) ClaimCommand(ctx context.Context, guard LiveGuard, canaries [][]byte) (*CommandDelivery, error) {
	return r.journal.ClaimCommand(ctx, guard, canaries)
}
func (r *ActivatedResumeMessageJournal) CheckPermissionClaim(ctx context.Context, guard LiveGuard, id uuid.UUID) error {
	return r.journal.CheckClaim(ctx, guard, id, "permission")
}
func (r *ActivatedResumeMessageJournal) ObservePermissionAdmission(ctx context.Context, guard LiveGuard, id, permissionID uuid.UUID, observed ReadPermission, decision string) (MessageStatus, error) {
	return r.journal.ObservePermissionAdmission(ctx, guard, id, permissionID, observed, decision)
}
