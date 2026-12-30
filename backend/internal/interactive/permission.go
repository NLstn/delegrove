package interactive

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	permissionSessionLimit = 64
	permissionOwnerLimit   = 256
	permissionSessionBytes = 1 << 20
	permissionOwnerBytes   = 4 << 20
)

// PermissionView contains no runtime identifier, keyed digest, prompt,
// tool argument or broad permission grant. Resources are shown only for
// the exact live qualified read request, before expiry or decision.
type PermissionView struct {
	ID            uuid.UUID
	Action        string
	Resources     []string
	ExpiresMillis int64
	State         string
	DecisionID    *uuid.UUID
}

func permissionModel(r permissionRecord) model.InteractivePermission {
	return model.InteractivePermission{SessionID: r.Scope.SessionID, ID: r.ID, ExecutionID: r.Scope.ExecutionID, OwnerID: r.Scope.OwnerID, TeamID: r.Scope.TeamID, Fence: r.Scope.Fence,
		KeyID: r.Source.KeyID, SourceTag: r.Source.Value, ContentTag: r.ContentTag, CreatedMillis: r.CreatedMillis, ExpiresMillis: r.ExpiresMillis, RetainUntilMillis: r.RetainUntilMillis, CipherBytes: int64(len(r.Ciphertext)), Ciphertext: r.Ciphertext}
}

func permissionFromModel(row model.InteractivePermission) (permissionRecord, error) {
	r := permissionRecord{Scope: Scope{row.SessionID, row.ExecutionID, row.OwnerID, row.TeamID, row.Fence}, ID: row.ID, Source: Tag{row.KeyID, row.SourceTag}, ContentTag: row.ContentTag, CreatedMillis: row.CreatedMillis, ExpiresMillis: row.ExpiresMillis, RetainUntilMillis: row.RetainUntilMillis, Ciphertext: row.Ciphertext}
	if !r.valid() || row.CipherBytes != int64(len(row.Ciphertext)) || (row.DecisionID != nil && *row.DecisionID == uuid.Nil) {
		return permissionRecord{}, ErrUnavailable
	}
	return r, nil
}

func permissionCapacity(tx *gorm.DB, scope Scope, size int64) error {
	for _, bucket := range []struct {
		where                 string
		id                    uuid.UUID
		countLimit, byteLimit int64
	}{{"owner_id = ?", scope.OwnerID, permissionOwnerLimit, permissionOwnerBytes}, {"session_id = ?", scope.SessionID, permissionSessionLimit, permissionSessionBytes}} {
		var usage struct{ Count, Bytes int64 }
		if tx.Model(&model.InteractivePermission{}).Where(bucket.where, bucket.id).Select("COUNT(*) AS count, COALESCE(SUM(cipher_bytes),0) AS bytes").Scan(&usage).Error != nil || usage.Count < 0 || usage.Bytes < 0 {
			return ErrUnavailable
		}
		if usage.Count >= bucket.countLimit || size > bucket.byteLimit-usage.Bytes {
			return ErrCapacity
		}
	}
	return nil
}

func permissionLookup(tx *gorm.DB, scope Scope, id uuid.UUID) (model.InteractivePermission, permissionRecord, error) {
	var row model.InteractivePermission
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&row, "session_id = ? AND id = ? AND execution_id = ? AND owner_id = ? AND team_id = ? AND fence = ?", scope.SessionID, id, scope.ExecutionID, scope.OwnerID, scope.TeamID, scope.Fence).Error != nil {
		return row, permissionRecord{}, ErrDenied
	}
	r, err := permissionFromModel(row)
	if err != nil || r.Scope != scope {
		return row, permissionRecord{}, ErrUnavailable
	}
	return row, r, nil
}

func (j *Journal) permissionView(tx *gorm.DB, row model.InteractivePermission, r permissionRecord, now time.Time, canaries [][]byte) (PermissionView, error) {
	out := PermissionView{ID: r.ID, Action: "read", ExpiresMillis: r.ExpiresMillis, State: "pending", DecisionID: row.DecisionID}
	if now.UnixMilli() >= r.RetainUntilMillis {
		return PermissionView{}, ErrDenied
	}
	if row.DecisionID != nil {
		command, err := commandLookup(tx, r.Scope, *row.DecisionID)
		if err != nil || (command.Kind != permissionOnceKind && command.Kind != permissionRejectKind) {
			return PermissionView{}, ErrUnavailable
		}
		c, err := j.activityCursor(tx, r.Scope, false)
		if err != nil || command.Sequence > c.LastCommandSequence {
			return PermissionView{}, ErrUnavailable
		}
		// Even after expiry, the keyed command evidence must bind this
		// exact pending request rather than trust the mutable decision ID.
		decision := "once"
		if command.Kind == permissionRejectKind {
			decision = "reject"
		}
		if !j.keys.matchesPermissionDecision(command, r.Scope, r, decision) {
			return PermissionView{}, ErrUnavailable
		}
		out.State = messageStatus(command, now).State
		return out, nil
	}
	if now.UnixMilli() >= r.ExpiresMillis {
		out.State = "expired"
		return out, nil
	}
	p, err := j.keys.openReadPermission(r, r.Scope, now, canaries)
	if err != nil {
		return PermissionView{}, err
	}
	out.Resources = p.Resources
	return out, nil
}

// RegisterReadPermission may be called only after a trusted bridge independently
// reads the exact pending request through the fixed native endpoint. Neither a
// bare runtime event nor a client-supplied scope/canary is a valid observation.
func (j *Journal) RegisterReadPermission(ctx context.Context, guard LiveGuard, p ReadPermission, canaries [][]byte) (PermissionView, error) {
	var out PermissionView
	if guard == nil {
		return out, ErrDenied
	}
	p, err := QualifyReadPermission(p.RuntimeID, "read", p.Resources, canaries)
	if err != nil {
		return out, err
	}
	err = j.transaction(ctx, func(tx *gorm.DB) error {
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
		c, err := j.activityCursor(tx, scope, true)
		if err != nil {
			return err
		}
		tags, err := j.keys.permissionSourceTags(scope, p.RuntimeID)
		if err != nil {
			return err
		}
		var retainedKeys []string
		if tx.Model(&model.InteractivePermission{}).Where("session_id = ?", scope.SessionID).Distinct("key_id").Pluck("key_id", &retainedKeys).Error != nil {
			return ErrUnavailable
		}
		for _, id := range retainedKeys {
			if _, ok := j.keys.keys[id]; !ok {
				return ErrUnavailable
			}
		}
		if j.resumeActivity != nil {
			if err := j.rejectPredecessorPermissionSource(tx, scope, c, p.RuntimeID); err != nil {
				return err
			}
		}
		values := make([]string, 0, len(tags))
		for _, tag := range tags {
			values = append(values, tag.Value)
		}
		var matches []model.InteractivePermission
		if tx.Where("session_id = ? AND execution_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND source_tag IN ?", scope.SessionID, scope.ExecutionID, scope.OwnerID, scope.TeamID, scope.Fence, values).Limit(2).Find(&matches).Error != nil || len(matches) > 1 {
			return ErrUnavailable
		}
		if len(matches) == 1 {
			r, err := permissionFromModel(matches[0])
			if err != nil {
				return err
			}
			if !j.keys.matchesReadPermission(r, scope, p) {
				return ErrConflict
			}
			out, err = j.permissionView(tx, matches[0], r, now, canaries)
			return err
		}
		if err = j.activityAllowsNew(tx, scope, c); err != nil {
			return err
		}
		var lease model.WorkerLease
		if tx.Select("deadline").Take(&lease, "execution_id = ? AND session_id = ? AND fence = ?", scope.ExecutionID, scope.SessionID, scope.Fence).Error != nil {
			return ErrDenied
		}
		expires := now.Add(permissionLife)
		if lease.Deadline.Before(expires) {
			expires = lease.Deadline
		}
		id, err := uuid.NewRandom()
		if err != nil {
			return ErrUnavailable
		}
		r, err := j.keys.sealReadPermission(scope, id, now, expires, p, canaries)
		if err != nil {
			return err
		}
		row := permissionModel(r)
		if err = permissionCapacity(tx, scope, row.CipherBytes); err != nil {
			return err
		}
		if tx.Create(&row).Error != nil {
			return ErrUnavailable
		}
		out, err = j.permissionView(tx, row, r, now, canaries)
		return err
	})
	if err != nil {
		return PermissionView{}, err
	}
	return out, nil
}

// GetReadPermission independently verifies current owner, repo entitlement,
// expected runtime execution/fence and the live lease. It does not expose
// stale resource names or private native identities.
func (j *Journal) GetReadPermission(ctx context.Context, guard MessageOwnerGuard, id uuid.UUID, canaries [][]byte) (PermissionView, error) {
	var out PermissionView
	if guard == nil || id == uuid.Nil {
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
		if _, err = j.activityCursor(tx, scope, false); err != nil {
			return err
		}
		row, r, err := permissionLookup(tx, scope, id)
		if err != nil {
			return err
		}
		out, err = j.permissionView(tx, row, r, now, canaries)
		return err
	})
	if err != nil {
		return PermissionView{}, err
	}
	return out, nil
}

// ListPendingReadPermissions returns only bounded qualified, still pending
// projections for the exact authorized live execution. Acknowledged,
// decided, and expired resources are never listed. There is no generic
// native tool-argument or runtime-ID relay.
func (j *Journal) ListPendingReadPermissions(ctx context.Context, guard MessageOwnerGuard, canaries [][]byte) ([]PermissionView, error) {
	if guard == nil {
		return nil, ErrDenied
	}
	var out []PermissionView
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
		if _, err = j.activityCursor(tx, scope, false); err != nil {
			return err
		}
		var rows []model.InteractivePermission
		if tx.Where("session_id = ? AND execution_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND decision_id IS NULL AND expires_millis > ?", scope.SessionID, scope.ExecutionID, scope.OwnerID, scope.TeamID, scope.Fence, now.UnixMilli()).Order("created_millis, id").Limit(permissionSessionLimit+1).Find(&rows).Error != nil || len(rows) > permissionSessionLimit {
			return ErrUnavailable
		}
		var size int64
		for _, row := range rows {
			r, err := permissionFromModel(row)
			if err != nil || r.Scope != scope || row.CipherBytes > permissionSessionBytes-size {
				return ErrUnavailable
			}
			size += row.CipherBytes
			view, err := j.permissionView(tx, row, r, now, canaries)
			if err != nil || view.State != "pending" {
				return ErrUnavailable
			}
			out = append(out, view)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// AdmitPermissionDecision atomically binds one exact pending request and one
// command, ordered with message commands. A duplicate exact idempotency
// token returns metadata, never extends or resets the request or command.
func (j *Journal) AdmitPermissionDecision(ctx context.Context, guard MessageOwnerGuard, permissionID, id uuid.UUID, decision string, canaries [][]byte) (MessageStatus, error) {
	var out MessageStatus
	if guard == nil || permissionID == uuid.Nil || id == uuid.Nil || (decision != "once" && decision != "reject") {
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
		if j.resumeActivity != nil && id == InitialMessageID(scope) {
			return ErrDenied
		}
		c, err := j.activityCursor(tx, scope, false)
		if err != nil {
			return err
		}
		pending, p, err := permissionLookup(tx, scope, permissionID)
		if err != nil {
			return err
		}
		prior, err := commandLookup(tx, scope, id)
		if err == nil {
			if pending.DecisionID == nil || *pending.DecisionID != id || !j.keys.matchesPermissionDecision(prior, scope, p, decision) {
				return ErrConflict
			}
			if prior.Sequence > c.LastCommandSequence || now.UnixMilli() >= prior.RetainUntilMillis {
				return ErrUnavailable
			}
			out = messageStatus(prior, now)
			return nil
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		if pending.DecisionID != nil {
			return ErrConflict
		}
		if err = j.activityAllowsNew(tx, scope, c); err != nil {
			return err
		}
		if c.LastCommandSequence == math.MaxInt64 {
			return ErrUnavailable
		}
		if _, err = j.keys.openReadPermission(p, scope, now, canaries); err != nil {
			return err
		}
		expires := now.Add(messageLife)
		if deadline := time.UnixMilli(p.ExpiresMillis); deadline.Before(expires) {
			expires = deadline
		}
		row, err := j.keys.sealPermissionDecision(scope, id, c.LastCommandSequence+1, now, expires, p, decision)
		if err != nil {
			return err
		}
		if err = commandCapacity(tx, scope, row.CipherBytes); err != nil {
			return err
		}
		if tx.Create(&row).Error != nil {
			return ErrUnavailable
		}
		res := tx.Model(&model.InteractivePermission{}).Where("session_id = ? AND id = ? AND owner_id = ? AND team_id = ? AND execution_id = ? AND fence = ? AND decision_id IS NULL AND expires_millis > ?", scope.SessionID, permissionID, scope.OwnerID, scope.TeamID, scope.ExecutionID, scope.Fence, now.UnixMilli()).UpdateColumn("decision_id", id)
		if res.Error != nil || res.RowsAffected != 1 {
			return ErrUnavailable
		}
		res = tx.Model(&model.InteractiveCursor{}).Where("session_id = ? AND owner_id = ? AND team_id = ? AND execution_id = ? AND fence = ? AND last_command_sequence = ?", c.SessionID, c.OwnerID, c.TeamID, scope.ExecutionID, scope.Fence, c.LastCommandSequence).UpdateColumn("last_command_sequence", row.Sequence)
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

// PermissionDelivery is private plaintext returned only once, to the exact
// authenticated bridge after its durable claim commits. The bridge MUST
// independently recheck the native pending request plus current scope,
// policy and expiry immediately before making one native reply.
// A lost response cannot be retried.
type PermissionDelivery struct {
	ID            uuid.UUID
	PermissionID  uuid.UUID
	Sequence      int64
	Request       ReadPermission
	Decision      string
	ExpiresMillis int64
}

func (j *Journal) permissionDelivery(tx *gorm.DB, scope Scope, row model.InteractiveCommand, now time.Time, canaries [][]byte) (*PermissionDelivery, error) {
	var rows []model.InteractivePermission
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("session_id = ? AND execution_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND decision_id = ?", scope.SessionID, scope.ExecutionID, scope.OwnerID, scope.TeamID, scope.Fence, row.ID).Limit(2).Find(&rows).Error != nil || len(rows) != 1 {
		return nil, ErrUnavailable
	}
	p, err := permissionFromModel(rows[0])
	if err != nil {
		return nil, err
	}
	d, err := j.keys.openPermissionDecision(row, scope, now, p)
	if err != nil {
		return nil, err
	}
	request, err := j.keys.openReadPermission(p, scope, now, canaries)
	if err != nil {
		return nil, err
	}
	return &PermissionDelivery{row.ID, p.ID, row.Sequence, request, d.Decision, row.ExpiresMillis}, nil
}

// ObservePermissionAdmission accepts only positive evidence from the trusted
// exact-scope source observer that the exact original native request received
// the admitted once/reject decision. An absent request, timeout, untrusted
// SSE event or arbitrary HTTP response is not evidence. This operation does
// not retry the decision or imply any tool execution outcome.
func (j *Journal) ObservePermissionAdmission(ctx context.Context, guard LiveGuard, id, permissionID uuid.UUID, observed ReadPermission, decision string) (MessageStatus, error) {
	var out MessageStatus
	if guard == nil || id == uuid.Nil || permissionID == uuid.Nil || !observed.valid() || (decision != "once" && decision != "reject") {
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
		pending, p, err := permissionLookup(tx, scope, permissionID)
		if err != nil {
			return err
		}
		if pending.DecisionID == nil || *pending.DecisionID != id {
			return ErrDenied
		}
		row, err := commandLookup(tx, scope, id)
		if err != nil || row.Sequence > c.LastCommandSequence || row.State == "queued" {
			return ErrDenied
		}
		if now.UnixMilli() >= row.RetainUntilMillis || now.UnixMilli() >= p.RetainUntilMillis ||
			!j.keys.matchesPermissionDecision(row, scope, p, decision) || !j.keys.matchesReadPermission(p, scope, observed) {
			return ErrConflict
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

// PrunePermissions removes at most a bounded batch of retained records only
// after terminal session/lease state. Commands are pruned subsequently;
// a still-retained permission must never lose its decision link.
func (j *Journal) PrunePermissions(ctx context.Context, owner model.Scope, sessionID uuid.UUID) (int, error) {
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
		var ids []uuid.UUID
		if tx.Model(&model.InteractivePermission{}).Where("session_id = ? AND owner_id = ? AND team_id = ? AND execution_id = ? AND fence = ? AND retain_until_millis <= ?", sessionID, owner.Owner, owner.Team, c.ExecutionID, c.Fence, now.UnixMilli()).Order("retain_until_millis,id").Limit(32).Pluck("id", &ids).Error != nil {
			return ErrUnavailable
		}
		if len(ids) == 0 {
			return nil
		}
		res := tx.Where("session_id = ? AND owner_id = ? AND team_id = ? AND execution_id = ? AND fence = ? AND id IN ? AND retain_until_millis <= ?", sessionID, owner.Owner, owner.Team, c.ExecutionID, c.Fence, ids, now.UnixMilli()).Delete(&model.InteractivePermission{})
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
