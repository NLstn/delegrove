package interactive

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	commandSessionLimit = 128
	commandOwnerLimit   = 512
	commandSessionBytes = 8 << 20
	commandOwnerBytes   = 32 << 20
)

var ErrAmbiguous = errors.New("interactive command admission is indeterminate")

// MessageOwnerGuard is provided only by trusted management-side code whose
// authenticated owner, session, expected execution/fence and current upstream
// entitlement have been independently established. A caller-supplied scope,
// runtime event or stale browser credential is NOT such a guard.
type MessageOwnerGuard func(*gorm.DB) (Scope, error)

type MessageStatus struct {
	ID            uuid.UUID
	Sequence      int64
	State         string
	ExpiresMillis int64
}

type MessageDelivery struct {
	ID               uuid.UUID
	Sequence         int64
	RuntimeMessageID string
	Text             string
	ExpiresMillis    int64
}

func runtimeMessageID(id uuid.UUID) string {
	return "msg_dg_" + strings.ReplaceAll(id.String(), "-", "")
}

func messageStatus(r model.InteractiveCommand, now time.Time) MessageStatus {
	state := r.State
	if now.UnixMilli() >= r.ExpiresMillis {
		if state == "queued" {
			state = "expired"
		}
		if state == "claimed" {
			state = "indeterminate"
		}
	}
	return MessageStatus{r.ID, r.Sequence, state, r.ExpiresMillis}
}

func commandLookup(tx *gorm.DB, scope Scope, id uuid.UUID) (model.InteractiveCommand, error) {
	var row model.InteractiveCommand
	err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&row, "session_id = ? AND id = ?", scope.SessionID, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return row, err
	}
	if err != nil {
		return row, ErrUnavailable
	}
	if commandScope(row) != scope || !validCommand(row) {
		return row, ErrDenied
	}
	return row, nil
}

func commandCapacity(tx *gorm.DB, scope Scope, size int64) error {
	for _, bucket := range []struct {
		where                 string
		id                    uuid.UUID
		countLimit, byteLimit int64
	}{{"owner_id = ?", scope.OwnerID, commandOwnerLimit, commandOwnerBytes}, {"session_id = ?", scope.SessionID, commandSessionLimit, commandSessionBytes}} {
		var usage struct{ Count, Bytes int64 }
		if tx.Model(&model.InteractiveCommand{}).Where(bucket.where, bucket.id).Select("COUNT(*) AS count, COALESCE(SUM(cipher_bytes),0) AS bytes").Scan(&usage).Error != nil || usage.Count < 0 || usage.Bytes < 0 {
			return ErrUnavailable
		}
		if usage.Count >= bucket.countLimit || size > bucket.byteLimit-usage.Bytes {
			return ErrCapacity
		}
	}
	return nil
}

// AdmitMessage writes an exact encrypted owner prompt before any external
// action. Only SendMessage is implemented here; permission decisions require
// distinct pending request state and may not be represented as text commands.
func (j *Journal) AdmitMessage(ctx context.Context, guard MessageOwnerGuard, id uuid.UUID, text string) (MessageStatus, error) {
	if guard == nil || id == uuid.Nil || !validMessage(text) {
		return MessageStatus{}, ErrDenied
	}
	return j.admitMessage(ctx, func(tx *gorm.DB) (Scope, string, error) { scope, e := guard(tx); return scope, text, e }, id, false)
}

// InitialMessageGuard derives the immutable originally submitted prompt
// under the same current authorization transaction. It is not a request
// field, and a workload does not get to select text or idempotency ID.
type InitialMessageGuard func(*gorm.DB) (Scope, string, error)

// InitialMessageID is reserved for the exact originally submitted prompt
// for this execution generation. A browser cannot claim this identifier
// as its own follow-up. A lost response only allows idempotent readback.
func InitialMessageID(scope Scope) uuid.UUID {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("delegrove/initial-message/v1/"+scope.SessionID.String()+"/"+scope.ExecutionID.String()+"/"+scope.OwnerID.String()+"/"+scope.TeamID.String()+"/"+fmt.Sprint(scope.Fence)))
}

// CheckOwnerInitialAdmission is used only by the authenticated owner
// management path under the journal transaction, before new activity.
func CheckOwnerInitialAdmission(tx *gorm.DB, scope Scope) error {
	if tx == nil || !scope.valid() {
		return ErrDenied
	}
	row, err := commandLookup(tx, scope, InitialMessageID(scope))
	if err != nil || !validCommand(row) || commandScope(row) != scope || row.Kind != messageKind || row.Sequence != 1 || row.State != "acknowledged" || row.AcknowledgedMillis <= 0 {
		return ErrDenied
	}
	return nil
}

func (j *Journal) AdmitInitialMessage(ctx context.Context, guard InitialMessageGuard) (MessageStatus, error) {
	if guard == nil || j.resumeActivity != nil {
		return MessageStatus{}, ErrDenied
	}
	return j.admitMessage(ctx, guard, uuid.Nil, true)
}

func (j *Journal) admitMessage(ctx context.Context, guard InitialMessageGuard, id uuid.UUID, initial bool) (MessageStatus, error) {
	var out MessageStatus
	if initial && j.resumeActivity != nil {
		return out, ErrDenied
	}
	err := j.transaction(ctx, func(tx *gorm.DB) error {
		scope, text, err := guard(tx)
		if err != nil || !scope.valid() || !validMessage(text) {
			return ErrDenied
		}
		if initial {
			id = InitialMessageID(scope)
		} else if id == InitialMessageID(scope) {
			return ErrDenied
		}
		now, err := capacity.Now(tx)
		if err != nil {
			return ErrUnavailable
		}
		if err = checkLiveScope(tx, scope, now); err != nil {
			return err
		}
		c, err := j.activityCursor(tx, scope, true)
		if err != nil {
			return err
		}
		// Owner replay is available immediately after activation, but
		// new messages must not race the bridge's first current
		// imported-origin idle witness. Preserve normal lock order:
		// live scope, authenticated cursor, then exact native binding.
		if j.resumeActivity != nil {
			live, _, err := j.resumeActivity(tx)
			if err != nil || Scope(live.Binding.Scope) != scope {
				return ErrDenied
			}
			ns := NativeScope{scope, live.Generation}
			native, err := nativeLookup(tx, ns)
			if err != nil || native.State != "bound" || native.Revision < 3 {
				return ErrDenied
			}
			payload, err := j.keys.openNative(native, ns)
			if err != nil || payload.Anchor == "" {
				return ErrDenied
			}
		}
		prior, err := commandLookup(tx, scope, id)
		if err == nil {
			if prior.Sequence > c.LastCommandSequence || initial && prior.Sequence != 1 || now.UnixMilli() >= prior.RetainUntilMillis {
				return ErrUnavailable
			}
			if !j.keys.matchesMessage(prior, scope, text) {
				return ErrConflict
			}
			if now.UnixMilli() < prior.ExpiresMillis {
				original, err := j.keys.openMessage(prior, scope, now)
				if err != nil || original != text {
					return ErrConflict
				}
			}
			// A repeated idempotency ID never renews its deadline, requeues
			// it, returns a prompt or permits an additional dispatch.
			out = messageStatus(prior, now)
			return nil
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		// Initial submission must be the first command. Never insert an
		// original prompt after another command or infer that it already ran.
		if initial && c.LastCommandSequence != 0 {
			return ErrConflict
		}
		if err = j.activityAllowsNew(tx, scope, c); err != nil {
			return err
		}
		if c.LastCommandSequence == math.MaxInt64 {
			return ErrUnavailable
		}
		var lease model.WorkerLease
		if tx.Select("deadline").Take(&lease, "execution_id = ? AND session_id = ? AND fence = ?", scope.ExecutionID, scope.SessionID, scope.Fence).Error != nil {
			return ErrDenied
		}
		expires := now.Add(messageLife)
		if lease.Deadline.Before(expires) {
			expires = lease.Deadline
		}
		row, err := j.keys.sealMessage(scope, id, c.LastCommandSequence+1, now, expires, text)
		if err != nil {
			return err
		}
		if err = commandCapacity(tx, scope, row.CipherBytes); err != nil {
			return err
		}
		if tx.Create(&row).Error != nil {
			return ErrUnavailable
		}
		res := tx.Model(&model.InteractiveCursor{}).Where("session_id = ? AND owner_id = ? AND team_id = ? AND execution_id = ? AND fence = ? AND last_command_sequence = ?", c.SessionID, c.OwnerID, c.TeamID, scope.ExecutionID, scope.Fence, c.LastCommandSequence).UpdateColumn("last_command_sequence", row.Sequence)
		if res.Error != nil || res.RowsAffected != 1 {
			return ErrUnavailable
		}
		out = messageStatus(row, now)
		return nil
	})
	if err != nil {
		return MessageStatus{}, err
	}
	return out, nil
}

// ClaimMessage is private to the independently authenticated current bridge.
// The durable claim commits BEFORE the plaintext is returned for one call
// to the exact fixed runtime endpoint. A second claim never returns it.
// A lost claim or response is ambiguous, not permission to retry; later
// prompts for this execution remain blocked until the source admission can
// be independently reconciled or the execution is terminated.
func (j *Journal) ClaimMessage(ctx context.Context, guard LiveGuard) (*MessageDelivery, error) {
	delivery, err := j.claimCommand(ctx, guard, nil, false)
	if err != nil || delivery == nil {
		return nil, err
	}
	return delivery.Message, nil
}

// ClaimCommand is the single ordered claim operation for both messages and
// qualified once/reject decisions. Never skip a queued command by kind.
func (j *Journal) ClaimCommand(ctx context.Context, guard LiveGuard, canaries [][]byte) (*CommandDelivery, error) {
	return j.claimCommand(ctx, guard, canaries, true)
}

type CommandDelivery struct {
	Message    *MessageDelivery
	Permission *PermissionDelivery
}

func (j *Journal) claimCommand(ctx context.Context, guard LiveGuard, canaries [][]byte, allowPermission bool) (*CommandDelivery, error) {
	if guard == nil {
		return nil, ErrDenied
	}
	var out *CommandDelivery
	err := j.transaction(ctx, func(tx *gorm.DB) error {
		scope, err := guard(tx)
		if err != nil || !scope.valid() {
			return ErrDenied
		}
		now, err := capacity.Now(tx)
		if err != nil {
			return ErrUnavailable
		}
		if err = checkLiveScope(tx, scope, now); err != nil {
			return err
		}
		c, err := j.activityCursor(tx, scope, false)
		if err != nil {
			return err
		}
		if err = j.activityAllowsNew(tx, scope, c); err != nil {
			return err
		}
		// A changed fence cannot make an earlier ambiguous claim vanish
		// within the same execution. Even if a caller mistakenly supplies
		// a fresh-fence guard, do not advance past the old claimed command.
		var claimed int64
		if tx.Model(&model.InteractiveCommand{}).Where("session_id = ? AND execution_id = ? AND owner_id = ? AND team_id = ? AND state = ?", scope.SessionID, scope.ExecutionID, scope.OwnerID, scope.TeamID, "claimed").Count(&claimed).Error != nil {
			return ErrUnavailable
		}
		if claimed != 0 {
			return ErrAmbiguous
		}
		// Expired unclaimed commands are never dispatched. A claimed
		// command blocks later commands even if it has expired.
		var row model.InteractiveCommand
		err = tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("session_id = ? AND execution_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND state = ? AND expires_millis > ?", scope.SessionID, scope.ExecutionID, scope.OwnerID, scope.TeamID, scope.Fence, "queued", now.UnixMilli()).Order("sequence").Take(&row).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		if err != nil || commandScope(row) != scope || !validCommand(row) || row.Sequence > c.LastCommandSequence {
			return ErrUnavailable
		}
		if row.State == "claimed" {
			return ErrAmbiguous
		}
		var delivery CommandDelivery
		switch row.Kind {
		case messageKind:
			text, err := j.keys.openMessage(row, scope, now)
			if err != nil {
				return err
			}
			delivery.Message = &MessageDelivery{row.ID, row.Sequence, runtimeMessageID(row.ID), text, row.ExpiresMillis}
		case permissionOnceKind, permissionRejectKind:
			if !allowPermission {
				return ErrUnavailable
			}
			d, err := j.permissionDelivery(tx, scope, row, now, canaries)
			if err != nil {
				return err
			}
			delivery.Permission = d
		default:
			return ErrUnavailable
		}
		res := tx.Model(&model.InteractiveCommand{}).Where("session_id = ? AND id = ? AND execution_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND state = ? AND claimed_millis = 0 AND acknowledged_millis = 0 AND expires_millis > ?", row.SessionID, row.ID, row.ExecutionID, row.OwnerID, row.TeamID, row.Fence, "queued", now.UnixMilli()).Updates(map[string]any{"state": "claimed", "claimed_millis": now.UnixMilli()})
		if res.Error != nil || res.RowsAffected != 1 {
			return ErrUnavailable
		}
		out = &delivery
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ClaimedMessage returns only the exact previously claimed command's
// identity, never the encrypted prompt. A restarted authenticated bridge
// can use this ID for a bounded positive source receipt lookup. If not
// found, the state stays ambiguous rather than returning a new delivery.
type ClaimedMessageRef struct {
	ID               uuid.UUID
	RuntimeMessageID string
	State            string
	ExpiresMillis    int64
}

func (j *Journal) ClaimedMessage(ctx context.Context, guard LiveGuard) (*ClaimedMessageRef, error) {
	if guard == nil {
		return nil, ErrDenied
	}
	var out *ClaimedMessageRef
	err := j.transaction(ctx, func(tx *gorm.DB) error {
		scope, err := guard(tx)
		if err != nil || !scope.valid() {
			return ErrDenied
		}
		now, err := capacity.Now(tx)
		if err != nil {
			return ErrUnavailable
		}
		if err = checkLiveScope(tx, scope, now); err != nil {
			return err
		}
		c, err := j.activityCursor(tx, scope, false)
		if err != nil {
			return err
		}
		var rows []model.InteractiveCommand
		if tx.Where("session_id = ? AND execution_id = ? AND owner_id = ? AND team_id = ? AND state = ?", scope.SessionID, scope.ExecutionID, scope.OwnerID, scope.TeamID, "claimed").Limit(2).Find(&rows).Error != nil {
			return ErrUnavailable
		}
		if len(rows) == 0 {
			return nil
		}
		if len(rows) != 1 {
			return ErrUnavailable
		}
		row := rows[0]
		if commandScope(row) != scope || row.Kind != messageKind {
			return ErrAmbiguous
		}
		if !validCommand(row) || row.Sequence > c.LastCommandSequence || now.UnixMilli() >= row.RetainUntilMillis {
			return ErrUnavailable
		}
		status := messageStatus(row, now)
		out = &ClaimedMessageRef{ID: row.ID, RuntimeMessageID: runtimeMessageID(row.ID), State: status.State, ExpiresMillis: row.ExpiresMillis}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ObserveMessageAdmission records only the exact independently observed
// source admission of a previously claimed command. The private verified
// source observer must establish the exact runtime message ID AND exact
// returned payload, not merely an untrusted event claiming a message ID.
// It may reconcile a response even after the dispatch deadline while the
// same execution/fence is still live. It does NOT re-dispatch or prove any
// model/tool execution outcome.
func (j *Journal) ObserveMessageAdmission(ctx context.Context, guard LiveGuard, id uuid.UUID, observedID, observedText string) (MessageStatus, error) {
	var out MessageStatus
	if guard == nil || id == uuid.Nil || observedID != runtimeMessageID(id) || !validMessage(observedText) {
		return out, ErrDenied
	}
	err := j.transaction(ctx, func(tx *gorm.DB) error {
		scope, err := guard(tx)
		if err != nil || !scope.valid() {
			return ErrDenied
		}
		now, err := capacity.Now(tx)
		if err != nil {
			return ErrUnavailable
		}
		if err = checkLiveScope(tx, scope, now); err != nil {
			return err
		}
		c, err := j.activityCursor(tx, scope, false)
		if err != nil {
			return err
		}
		row, err := commandLookup(tx, scope, id)
		if err != nil || row.Sequence > c.LastCommandSequence || row.State == "queued" {
			return ErrDenied
		}
		if now.UnixMilli() >= row.RetainUntilMillis || !j.keys.matchesMessage(row, scope, observedText) {
			return ErrConflict
		}
		if now.UnixMilli() < row.ExpiresMillis {
			text, err := j.keys.openMessage(row, scope, now)
			if err != nil || text != observedText {
				return ErrConflict
			}
		}
		if row.State == "acknowledged" {
			out = messageStatus(row, now)
			return nil
		}
		if now.UnixMilli() < row.ClaimedMillis {
			return ErrUnavailable
		}
		res := tx.Model(&model.InteractiveCommand{}).Where("session_id = ? AND id = ? AND execution_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND state = ? AND claimed_millis = ? AND acknowledged_millis = 0", row.SessionID, row.ID, row.ExecutionID, row.OwnerID, row.TeamID, row.Fence, "claimed", row.ClaimedMillis).Updates(map[string]any{"state": "acknowledged", "acknowledged_millis": now.UnixMilli()})
		if res.Error != nil || res.RowsAffected != 1 {
			return ErrUnavailable
		}
		row.State = "acknowledged"
		row.AcknowledgedMillis = now.UnixMilli()
		out = messageStatus(row, now)
		return nil
	})
	if err != nil {
		return MessageStatus{}, err
	}
	return out, nil
}

// PruneCommands is a bounded trusted maintenance primitive. No command
// can be pruned while the session or lease is live. Retain the monotonic
// command sequence even when payloads and idempotency rows expire; a
// delayed caller must still specify its original expected execution/fence.
func (j *Journal) PruneCommands(ctx context.Context, owner model.Scope, sessionID uuid.UUID) (int, error) {
	deleted := 0
	err := j.transaction(ctx, func(tx *gorm.DB) error {
		session, err := scopedSession(tx, sessionID, owner, false)
		if err != nil {
			return err
		}
		if session.Status != model.Succeeded && session.Status != model.Failed && session.Status != model.Cancelled {
			return ErrDenied
		}
		var active int64
		if tx.Model(&model.WorkerLease{}).Where("session_id = ? AND phase <> ?", sessionID, "terminal").Count(&active).Error != nil || active != 0 {
			return ErrDenied
		}
		c, err := cursor(tx, sessionID, owner, false)
		if err != nil {
			return err
		}
		now, err := capacity.Now(tx)
		if err != nil {
			return ErrUnavailable
		}
		var rows []model.InteractiveCommand
		if tx.Select("id", "sequence").Where("session_id = ? AND owner_id = ? AND team_id = ? AND execution_id = ? AND fence = ? AND retain_until_millis <= ?", sessionID, owner.Owner, owner.Team, c.ExecutionID, c.Fence, now.UnixMilli()).Where("NOT EXISTS (SELECT 1 FROM interactive_permissions p WHERE p.session_id = interactive_commands.session_id AND p.decision_id = interactive_commands.id)").Order("sequence").Limit(32).Find(&rows).Error != nil {
			return ErrUnavailable
		}
		if len(rows) == 0 {
			return nil
		}
		ids := make([]uuid.UUID, 0, len(rows))
		for _, row := range rows {
			if row.ID == uuid.Nil || row.Sequence <= 0 || row.Sequence > c.LastCommandSequence {
				return ErrUnavailable
			}
			ids = append(ids, row.ID)
		}
		res := tx.Where("session_id = ? AND owner_id = ? AND team_id = ? AND execution_id = ? AND fence = ? AND id IN ? AND retain_until_millis <= ?", sessionID, owner.Owner, owner.Team, c.ExecutionID, c.Fence, ids, now.UnixMilli()).Delete(&model.InteractiveCommand{})
		if res.Error != nil || res.RowsAffected != int64(len(ids)) {
			return ErrUnavailable
		}
		deleted = int(res.RowsAffected)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return deleted, nil
}

// GetMessageStatus returns only metadata, including an explicit indeterminate
// status after a claimed command expires. It independently checks current
// owner/team membership and the supplied current repository guard, including
// after a session becomes terminal. Status is not dispatch authorization.
func (j *Journal) GetMessageStatus(ctx context.Context, scope Scope, id uuid.UUID, guard OwnerGuard) (MessageStatus, error) {
	var out MessageStatus
	if id == uuid.Nil || guard == nil || !scope.valid() {
		return out, ErrDenied
	}
	owner := model.Scope{Owner: scope.OwnerID, Team: scope.TeamID}
	sessionID := scope.SessionID
	err := j.transaction(ctx, func(tx *gorm.DB) error {
		if _, err := scopedSession(tx, sessionID, owner, true); err != nil {
			return err
		}
		if guard(tx, owner, sessionID) != nil {
			return ErrDenied
		}
		c, err := j.activityCursor(tx, scope, false)
		if err != nil {
			return err
		}
		var row model.InteractiveCommand
		if tx.Take(&row, "session_id = ? AND id = ? AND owner_id = ? AND team_id = ? AND execution_id = ? AND fence = ?", sessionID, id, owner.Owner, owner.Team, scope.ExecutionID, scope.Fence).Error != nil ||
			commandScope(row) != scope || !validCommand(row) || row.Kind != messageKind || row.Sequence > c.LastCommandSequence {
			return ErrDenied
		}
		now, err := capacity.Now(tx)
		if err != nil {
			return ErrUnavailable
		}
		if now.UnixMilli() >= row.RetainUntilMillis {
			return ErrDenied
		}
		out = messageStatus(row, now)
		return nil
	})
	if err != nil {
		return MessageStatus{}, err
	}
	return out, nil
}

// CheckClaim is a read-only recheck immediately before the trusted bridge
// invokes a single native action. It never issues another delivery,
// renews an expiry, acknowledges a source, or infers whether it ran.
func (j *Journal) CheckClaim(ctx context.Context, guard LiveGuard, id uuid.UUID, kind string) error {
	if guard == nil || id == uuid.Nil || (kind != "message" && kind != "permission") {
		return ErrDenied
	}
	return j.transaction(ctx, func(tx *gorm.DB) error {
		scope, err := guard(tx)
		if err != nil || !scope.valid() {
			return ErrDenied
		}
		now, err := capacity.Now(tx)
		if err != nil {
			return ErrUnavailable
		}
		if err = checkLiveScope(tx, scope, now); err != nil {
			return err
		}
		c, err := j.activityCursor(tx, scope, false)
		if err != nil {
			return err
		}
		var rows []model.InteractiveCommand
		if tx.Where("session_id = ? AND execution_id = ? AND owner_id = ? AND team_id = ? AND state = ?", scope.SessionID, scope.ExecutionID, scope.OwnerID, scope.TeamID, "claimed").Limit(2).Find(&rows).Error != nil {
			return ErrUnavailable
		}
		if len(rows) != 1 {
			return ErrAmbiguous
		}
		row := rows[0]
		if row.ID != id || commandScope(row) != scope || !validCommand(row) || row.Sequence > c.LastCommandSequence || now.UnixMilli() >= row.ExpiresMillis {
			return ErrDenied
		}
		if kind == "message" && row.Kind != messageKind || kind == "permission" && row.Kind != permissionOnceKind && row.Kind != permissionRejectKind {
			return ErrDenied
		}
		if kind == "permission" {
			var pending []model.InteractivePermission
			if tx.Where("session_id = ? AND execution_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND decision_id = ?", scope.SessionID, scope.ExecutionID, scope.OwnerID, scope.TeamID, scope.Fence, row.ID).Limit(2).Find(&pending).Error != nil || len(pending) != 1 {
				return ErrDenied
			}
			p, err := permissionFromModel(pending[0])
			if err != nil || now.UnixMilli() >= p.ExpiresMillis {
				return ErrDenied
			}
			decision := "once"
			if row.Kind == permissionRejectKind {
				decision = "reject"
			}
			if !j.keys.matchesPermissionDecision(row, scope, p, decision) {
				return ErrDenied
			}
		}
		return nil
	})
}
