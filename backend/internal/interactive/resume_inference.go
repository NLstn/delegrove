package interactive

import (
	"errors"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// CheckActivatedResumeInferenceInTransaction is only usable by trusted
// control after independently authenticating the restored workload and
// source under this transaction. It admits model activity only for an
// authentic newly claimed/acknowledged successor owner message, not for
// importing, discovering models, replaying the old prompt or idling.
func (k *Keyring) CheckActivatedResumeInferenceInTransaction(tx *gorm.DB, live runtimegrant.RuntimeGrantPin, pin model.InteractiveModelPin) (uuid.UUID, error) {
	if k == nil || tx == nil {
		return uuid.Nil, ErrDenied
	}
	scope := Scope(live.Binding.Scope)
	j := &Journal{keys: k, resumeActivity: func(*gorm.DB) (runtimegrant.RuntimeGrantPin, model.InteractiveModelPin, error) {
		return live, pin, nil
	}}
	if !scope.valid() || !pin.Valid() {
		return uuid.Nil, ErrDenied
	}
	now, err := capacity.Now(tx)
	if err != nil || !live.Live(now) || checkLiveScope(tx, scope, now) != nil {
		return uuid.Nil, ErrDenied
	}
	c, err := j.activityCursor(tx, scope, false)
	if err != nil || j.activityAllowsNew(tx, scope, c) != nil {
		return uuid.Nil, ErrDenied
	}
	ns := NativeScope{scope, live.Generation}
	native, err := nativeLookup(tx, ns)
	if err != nil || native.State != "bound" || native.Revision < 3 || now.UnixMilli() >= native.RetainUntilMillis {
		return uuid.Nil, ErrDenied
	}
	payload, err := k.openNative(native, ns)
	if err != nil || payload.Anchor == "" {
		return uuid.Nil, ErrDenied
	}
	var row model.InteractiveCommand
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("session_id = ? AND execution_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND kind = ? AND state IN ? AND sequence > ? AND sequence <= ?", scope.SessionID, scope.ExecutionID, scope.OwnerID, scope.TeamID, scope.Fence, messageKind, []string{"claimed", "acknowledged"}, c.OriginCommandSequence, c.LastCommandSequence).Order("sequence DESC").Take(&row).Error != nil ||
		!validCommand(row) || now.UnixMilli() < row.ClaimedMillis || now.UnixMilli() >= row.RetainUntilMillis || (row.State == "claimed" && now.UnixMilli() >= row.ExpiresMillis) || (row.State == "acknowledged" && now.UnixMilli() < row.AcknowledgedMillis) {
		return uuid.Nil, ErrDenied
	}
	raw, err := k.authenticateCommand(row, scope)
	defer clear(raw)
	if err != nil || !validMessage(string(raw)) {
		return uuid.Nil, ErrDenied
	}
	// A positive settled idle/Finish witness closes admission for the
	// previous owner message. A newly claimed message after that witness
	// is allowed; queued work and an old acknowledged permission are not.
	var ready model.InteractiveFinish
	err = tx.Take(&ready, "execution_id = ?", scope.ExecutionID).Error
	if err == nil && (ready.State != "ready" || ready.CommandSequence >= row.Sequence) || err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return uuid.Nil, ErrDenied
	}
	return row.ID, nil
}
