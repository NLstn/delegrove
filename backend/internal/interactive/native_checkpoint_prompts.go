package interactive

import (
	"bytes"
	"encoding/json"
	"math"
	"time"

	"github.com/google/uuid"

	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// retainedCheckpointCommand authenticates acknowledged history for a
// checkpoint, not a command delivery. The original delivery expiry is
// unchanged. Retained history is usable only under its separate immutable
// retention boundary and never for queued, claimed, or future receipts.
func (k *Keyring) retainedCheckpointCommand(r model.InteractiveCommand, scope Scope, now time.Time) ([]byte, error) {
	ms := now.UnixMilli()
	if r.State != "acknowledged" || r.AcknowledgedMillis > ms || ms < r.CreatedMillis || ms >= r.RetainUntilMillis {
		return nil, ErrUnavailable
	}
	return k.authenticateCommand(r, scope)
}

// verifyCheckpointPermission authenticates retained read-request evidence
// without making its resources or native permission ID available to any
// caller. Qualification of old history is not permission to execute a tool.
func (k *Keyring) verifyCheckpointPermission(r permissionRecord, scope Scope) bool {
	if k == nil || !r.valid() || r.Scope != scope {
		return false
	}
	keys, ok := k.keys[r.Source.KeyID]
	if !ok || len(r.Ciphertext) < keys.permissionCipher.Overhead() {
		return false
	}
	raw, e := keys.permissionCipher.Open(nil, nil, r.Ciphertext, permissionAAD(r))
	if e != nil {
		return false
	}
	defer clear(raw)
	var p ReadPermission
	return json.Unmarshal(raw, &p) == nil && k.matchesReadPermission(r, scope, p)
}

type checkpointPromptHistory struct {
	Prompts           []CheckpointPrompt
	RetainUntilMillis int64
}

// reconstructCheckpointPrompts derives the exact admitted user history
// from the trusted encrypted journal, independent of the raw native
// export. It is an inactive private qualification primitive: the caller
// must hold the policy/session/lease locks and independently establish
// current scope, quietness, and exact witnessed command high-water mark.
// The returned retention ceiling is the earliest source record expiry;
// any future checkpoint must expire no later than that bound and the
// native/workspace snapshot retention. It does not reserve a checkpoint,
// deliver a command, or restore a grant.
//
// The legacy command sequence is session-wide. Until execution segments
// exist, any missing, mixed, unacknowledged, expired or unqualified record
// makes the whole history unavailable. This includes acknowledged
// permission decisions; they are authenticated but never re-dispatched
// or represented as a user prompt.
func (k *Keyring) reconstructCheckpointPrompts(tx *gorm.DB, scope Scope, lastCommandSequence int64, now time.Time) (checkpointPromptHistory, error) {
	return k.reconstructCheckpointPromptScope(tx, scope, lastCommandSequence, now, false)
}

// The root-only variant is reserved for an independently qualified
// activated two-segment lineage. Other callers keep the original
// session-wide mixed-history rejection.
func (k *Keyring) reconstructCheckpointPromptScope(tx *gorm.DB, scope Scope, lastCommandSequence int64, now time.Time, rootOnly bool) (checkpointPromptHistory, error) {
	if tx == nil || k == nil || !scope.valid() || lastCommandSequence <= 0 || lastCommandSequence > commandSessionLimit {
		return checkpointPromptHistory{}, ErrUnavailable
	}
	tx = tx.Session(&gorm.Session{Logger: logger.Default.LogMode(logger.Silent)})
	root := tx.Where("session_id = ?", scope.SessionID)
	if rootOnly {
		root = root.Where("execution_id = ?", scope.ExecutionID)
	}
	var rows []model.InteractiveCommand
	if e := root.Session(&gorm.Session{}).Order("sequence").Limit(commandSessionLimit + 1).Find(&rows).Error; e != nil || int64(len(rows)) != lastCommandSequence {
		return checkpointPromptHistory{}, ErrUnavailable
	}
	defer func() {
		for i := range rows {
			clear(rows[i].Ciphertext)
		}
	}()
	var permissions []model.InteractivePermission
	if e := root.Session(&gorm.Session{}).Limit(permissionSessionLimit + 1).Find(&permissions).Error; e != nil || len(permissions) > permissionSessionLimit {
		return checkpointPromptHistory{}, ErrUnavailable
	}
	defer func() {
		for i := range permissions {
			clear(permissions[i].Ciphertext)
		}
	}()
	retainUntil := int64(math.MaxInt64)
	byDecision := make(map[uuid.UUID]permissionRecord, len(permissions))
	for _, row := range permissions {
		p, e := permissionFromModel(row)
		if e != nil || p.Scope != scope || row.DecisionID == nil || now.UnixMilli() >= p.RetainUntilMillis || now.UnixMilli() < p.CreatedMillis || !k.verifyCheckpointPermission(p, scope) {
			return checkpointPromptHistory{}, ErrUnavailable
		}
		if _, exists := byDecision[*row.DecisionID]; exists {
			return checkpointPromptHistory{}, ErrUnavailable
		}
		byDecision[*row.DecisionID] = p
		retainUntil = min(retainUntil, p.RetainUntilMillis)
	}
	prompts := make([]CheckpointPrompt, 0)
	total := 0
	for i, r := range rows {
		if commandScope(r) != scope || r.Sequence != int64(i+1) || (i == 0 && (r.Kind != messageKind || r.ID != InitialMessageID(scope))) {
			return checkpointPromptHistory{}, ErrUnavailable
		}
		retainUntil = min(retainUntil, r.RetainUntilMillis)
		raw, e := k.retainedCheckpointCommand(r, scope, now)
		if e != nil {
			return checkpointPromptHistory{}, e
		}
		if r.Kind == messageKind {
			if len(prompts) >= maxCheckpointPrompts || len(raw) > NativeCheckpointLimit-total || !validMessage(string(raw)) {
				clear(raw)
				return checkpointPromptHistory{}, ErrUnavailable
			}
			total += len(raw)
			prompts = append(prompts, CheckpointPrompt{ID: runtimeMessageID(r.ID), Text: string(raw)})
		} else {
			// Validate the exact immutable pending identity and the
			// acknowledged one-time decision, without reopening the old
			// permission for delivery or including its content in prompts.
			p, ok := byDecision[r.ID]
			var d permissionDecision
			if !ok || json.Unmarshal(raw, &d) != nil || !d.valid() || d.kind() != r.Kind || !k.matchesPermissionDecision(r, scope, p, d.Decision) {
				clear(raw)
				return checkpointPromptHistory{}, ErrUnavailable
			}
			canonical, e := json.Marshal(d)
			equivalent := e == nil && bytes.Equal(canonical, raw)
			clear(canonical)
			if !equivalent {
				clear(raw)
				return checkpointPromptHistory{}, ErrUnavailable
			}
			delete(byDecision, r.ID)
		}
		clear(raw)
	}
	if len(prompts) == 0 || len(byDecision) != 0 {
		return checkpointPromptHistory{}, ErrUnavailable
	}
	return checkpointPromptHistory{Prompts: prompts, RetainUntilMillis: retainUntil}, nil
}
