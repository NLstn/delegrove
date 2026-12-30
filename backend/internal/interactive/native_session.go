package interactive

import (
	"context"
	"crypto/hmac"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// NativeScope adds the immutable interactive grant generation to the
// existing owner/execution/fence scope. Only the authenticated trusted
// runtime/source proof may supply this guard.
type NativeScope struct {
	Scope      Scope
	Generation uuid.UUID
}

func (s NativeScope) valid() bool { return s.Scope.valid() && s.Generation != uuid.Nil }

type NativeGuard func(*gorm.DB) (NativeScope, error)

// Private state returned only to the same current authenticated bridge;
// never included in public owner replay or metadata.
type NativeSessionView struct {
	CreationID        uuid.UUID
	RuntimeID         string
	Anchor            string
	Revision          int64
	LastEventSequence int64
}

func (j *Journal) nativeContext(tx *gorm.DB, guard NativeGuard, create bool) (NativeScope, time.Time, model.InteractiveCursor, error) {
	var c model.InteractiveCursor
	if guard == nil || (create && j.resumeActivity != nil) {
		return NativeScope{}, time.Time{}, c, ErrDenied
	}
	scope, e := guard(tx)
	if e != nil || !scope.valid() {
		return NativeScope{}, time.Time{}, c, ErrDenied
	}
	now, e := capacity.Now(tx)
	if e != nil {
		return scope, now, c, ErrUnavailable
	}
	if e = checkLiveScope(tx, scope.Scope, now); e != nil {
		return scope, now, c, e
	}
	var grant model.InteractiveRuntimeGrant
	if tx.Take(&grant, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND generation = ?", scope.Scope.ExecutionID, scope.Scope.SessionID, scope.Scope.OwnerID, scope.Scope.TeamID, scope.Scope.Fence, scope.Generation).Error != nil ||
		grant.Mode != env.WorkspaceInteractiveV1 || grant.IssuedMillis <= 0 || grant.ExpiresMillis-grant.IssuedMillis > runtimegrant.MaxLife.Milliseconds() || grant.PodID == uuid.Nil || grant.KeyID == "" || now.UnixMilli() < grant.IssuedMillis || now.UnixMilli() >= grant.ExpiresMillis {
		return scope, now, c, ErrDenied
	}
	var lease model.WorkerLease
	if tx.Select("holder_id", "binding").Take(&lease, "execution_id = ? AND session_id = ? AND fence = ?", scope.Scope.ExecutionID, scope.Scope.SessionID, scope.Scope.Fence).Error != nil ||
		lease.HolderID != grant.HolderID || lease.Binding != grant.Installation {
		return scope, now, c, ErrDenied
	}
	c, e = j.activityCursor(tx, scope.Scope, create)
	return scope, now, c, e
}
func (NativeSessionView) String() string   { return "[private native session checkpoint]" }
func (NativeSessionView) GoString() string { return "[private native session checkpoint]" }

func nativeLookup(tx *gorm.DB, scope NativeScope) (model.InteractiveNativeSession, error) {
	var row model.InteractiveNativeSession
	e := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&row, "execution_id = ?", scope.Scope.ExecutionID).Error
	if errors.Is(e, gorm.ErrRecordNotFound) {
		return row, e
	}
	if e != nil || !validNativeRecord(row) || nativeScope(row) != scope {
		return row, ErrDenied
	}
	return row, nil
}
func nativeView(row model.InteractiveNativeSession, p nativePayload) NativeSessionView {
	return NativeSessionView{row.CreationID, p.RuntimeID, p.Anchor, row.Revision, row.LastEventSequence}
}
func nativeCAS(tx *gorm.DB, old, next model.InteractiveNativeSession) error {
	if !validNativeRecord(old) || !validNativeRecord(next) || nativeScope(old) != nativeScope(next) || old.CreationID != next.CreationID ||
		old.CreatedMillis != next.CreatedMillis || old.RetainUntilMillis != next.RetainUntilMillis || next.Revision != old.Revision+1 {
		return ErrUnavailable
	}
	res := tx.Model(&model.InteractiveNativeSession{}).Where("execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND grant_generation = ? AND creation_id = ? AND state = ? AND revision = ? AND last_event_sequence = ?", old.ExecutionID, old.SessionID, old.OwnerID, old.TeamID, old.Fence, old.GrantGeneration, old.CreationID, old.State, old.Revision, old.LastEventSequence).
		Updates(map[string]any{"state": next.State, "revision": next.Revision, "last_event_sequence": next.LastEventSequence, "key_id": next.KeyID, "payload_tag": next.PayloadTag, "advance_tag": next.AdvanceTag, "cipher_bytes": next.CipherBytes, "ciphertext": next.Ciphertext})
	if res.Error != nil || res.RowsAffected != 1 {
		return ErrUnavailable
	}
	return nil
}

// BeginNativeSession commits one creation intent before returning a private
// ID. No retry may create a second native session, even after response loss
// or process death. A lost native creation witness remains ambiguous.
func (j *Journal) BeginNativeSession(ctx context.Context, guard NativeGuard) (uuid.UUID, error) {
	var id uuid.UUID
	e := j.transaction(ctx, func(tx *gorm.DB) error {
		scope, now, c, e := j.nativeContext(tx, guard, true)
		if e != nil {
			return e
		}
		_, e = nativeLookup(tx, scope)
		if e == nil {
			return ErrAmbiguous
		}
		if !errors.Is(e, gorm.ErrRecordNotFound) {
			return e
		}
		// No retained output from this execution may precede its private
		// native binding. A different execution may have older events.
		var prior int64
		if tx.Model(&model.InteractiveEvent{}).Where("execution_id = ?", scope.Scope.ExecutionID).Count(&prior).Error != nil || prior != 0 {
			return ErrDenied
		}
		id, e = uuid.NewRandom()
		if e != nil {
			return ErrUnavailable
		}
		r := model.InteractiveNativeSession{ExecutionID: scope.Scope.ExecutionID, SessionID: scope.Scope.SessionID, OwnerID: scope.Scope.OwnerID, TeamID: scope.Scope.TeamID, Fence: scope.Scope.Fence, GrantGeneration: scope.Generation, CreationID: id, State: "creating", LastEventSequence: c.LastSequence, CreatedMillis: now.UnixMilli(), RetainUntilMillis: now.UnixMilli() + maxRetention}
		if !validNativeRecord(r) || tx.Create(&r).Error != nil {
			return ErrUnavailable
		}
		return nil
	})
	if e != nil {
		return uuid.Nil, e
	}
	return id, nil
}

// BindNativeSession accepts only a positive exact native creation witness
// from the trusted bridge under the same current creation intent. An exact
// receipt retry is idempotent; another native ID is always refused.
func (j *Journal) BindNativeSession(ctx context.Context, guard NativeGuard, creationID uuid.UUID, runtimeID string) (NativeSessionView, error) {
	var out NativeSessionView
	if j.resumeActivity != nil || creationID == uuid.Nil || !nativeSessionID.MatchString(runtimeID) {
		return out, ErrDenied
	}
	e := j.transaction(ctx, func(tx *gorm.DB) error {
		scope, now, c, e := j.nativeContext(tx, guard, false)
		if e != nil {
			return e
		}
		r, e := nativeLookup(tx, scope)
		if e != nil || r.CreationID != creationID || now.UnixMilli() >= r.RetainUntilMillis || r.LastEventSequence > c.LastSequence || r.LastEventSequence < c.ReplayFloor {
			return ErrDenied
		}
		if r.State == "bound" {
			p, e := j.keys.openNative(r, scope)
			if e != nil {
				return e
			}
			if p.RuntimeID != runtimeID {
				return ErrConflict
			}
			out = nativeView(r, p)
			return nil
		}
		if c.LastSequence != r.LastEventSequence {
			return ErrConflict
		}
		next := r
		next.State = "bound"
		next.Revision = 1
		p := nativePayload{RuntimeID: runtimeID}
		next, e = j.keys.sealNative(next, p)
		if e != nil {
			return e
		}
		if e = nativeCAS(tx, r, next); e != nil {
			return e
		}
		out = nativeView(next, p)
		return nil
	})
	if e != nil {
		return NativeSessionView{}, e
	}
	return out, nil
}

// NativeSession returns only a previously positively bound session and
// durable anchor; a creating record is ambiguous, not a new-create order.
func (j *Journal) NativeSession(ctx context.Context, guard NativeGuard) (*NativeSessionView, error) {
	var out *NativeSessionView
	e := j.transaction(ctx, func(tx *gorm.DB) error {
		scope, now, c, e := j.nativeContext(tx, guard, false)
		if e != nil {
			return e
		}
		r, e := nativeLookup(tx, scope)
		if errors.Is(e, gorm.ErrRecordNotFound) {
			return nil
		}
		if e != nil || now.UnixMilli() >= r.RetainUntilMillis || r.LastEventSequence > c.LastSequence || r.LastEventSequence < c.ReplayFloor {
			return ErrDenied
		}
		if r.State != "bound" {
			return ErrAmbiguous
		}
		p, e := j.keys.openNative(r, scope)
		if e != nil {
			return e
		}
		v := nativeView(r, p)
		out = &v
		return nil
	})
	if e != nil {
		return nil, e
	}
	return out, nil
}

// BoundNativeGuard verifies the persisted exact native session inside the
// same transaction as every runtime journal operation. A completed event
// additionally requires initialization from the first positive message
// admission, atomically with the append. No runtime-selected scope.
func (j *Journal) BoundNativeGuard(guard NativeGuard, runtimeID string, requireAnchor bool) LiveGuard {
	return func(tx *gorm.DB) (Scope, error) {
		scope, now, c, e := j.nativeContext(tx, guard, false)
		if e != nil {
			return Scope{}, e
		}
		r, p, e := j.boundNative(tx, scope, now, c, runtimeID)
		if e != nil {
			return Scope{}, e
		}
		if requireAnchor && p.Anchor == "" {
			if j.resumeActivity != nil {
				return Scope{}, ErrDenied
			}
			_, e = j.initializeNativeAnchor(tx, scope, now, c, r, p, uuid.Nil)
			if e != nil {
				return Scope{}, e
			}
		}
		return scope.Scope, nil
	}
}
func (j *Journal) boundNative(tx *gorm.DB, scope NativeScope, now time.Time, c model.InteractiveCursor, runtimeID string) (model.InteractiveNativeSession, nativePayload, error) {
	r, e := nativeLookup(tx, scope)
	if e != nil || r.State != "bound" || now.UnixMilli() >= r.RetainUntilMillis || r.LastEventSequence > c.LastSequence || r.LastEventSequence < c.ReplayFloor {
		return r, nativePayload{}, ErrDenied
	}
	p, e := j.keys.openNative(r, scope)
	if e != nil {
		return r, p, e
	}
	if p.RuntimeID != runtimeID {
		return r, nativePayload{}, ErrDenied
	}
	return r, p, nil
}

// EnsureNativeAnchor derives the first exact acknowledged command from
// durable metadata, not a caller guess. A response lost after its admission
// can be recovered on restart without reissuing the native prompt. Before
// the first positive witness, no anchor is returned.
func (j *Journal) EnsureNativeAnchor(ctx context.Context, guard NativeGuard, runtimeID string) (NativeSessionView, error) {
	var out NativeSessionView
	e := j.transaction(ctx, func(tx *gorm.DB) error {
		scope, now, c, e := j.nativeContext(tx, guard, false)
		if e != nil {
			return e
		}
		r, p, e := j.boundNative(tx, scope, now, c, runtimeID)
		if e != nil {
			return e
		}
		if p.Anchor != "" {
			out = nativeView(r, p)
			return nil
		}
		if j.resumeActivity != nil {
			return ErrDenied
		}
		out, e = j.initializeNativeAnchor(tx, scope, now, c, r, p, uuid.Nil)
		if errors.Is(e, ErrAmbiguous) {
			out = nativeView(r, p)
			return nil
		}
		return e
	})
	if e != nil {
		return NativeSessionView{}, e
	}
	return out, nil
}

// InitializeNativeAnchor is the exact first-command variant used by
// trusted journal qualification. The bridge uses EnsureNativeAnchor.
func (j *Journal) InitializeNativeAnchor(ctx context.Context, guard NativeGuard, commandID uuid.UUID) (NativeSessionView, error) {
	var out NativeSessionView
	if commandID == uuid.Nil || j.resumeActivity != nil {
		return out, ErrDenied
	}
	e := j.transaction(ctx, func(tx *gorm.DB) error {
		scope, now, c, e := j.nativeContext(tx, guard, false)
		if e != nil {
			return e
		}
		r, e := nativeLookup(tx, scope)
		if e != nil || r.State != "bound" || now.UnixMilli() >= r.RetainUntilMillis {
			return ErrDenied
		}
		p, e := j.keys.openNative(r, scope)
		if e != nil {
			return e
		}
		if p.Anchor != "" {
			if p.Anchor != runtimeMessageID(commandID) {
				return ErrConflict
			}
			out = nativeView(r, p)
			return nil
		}
		out, e = j.initializeNativeAnchor(tx, scope, now, c, r, p, commandID)
		if errors.Is(e, ErrAmbiguous) {
			return ErrDenied
		}
		return e
	})
	if e != nil {
		return NativeSessionView{}, e
	}
	return out, nil
}

func (j *Journal) initializeNativeAnchor(tx *gorm.DB, scope NativeScope, now time.Time, c model.InteractiveCursor, r model.InteractiveNativeSession, p nativePayload, commandID uuid.UUID) (NativeSessionView, error) {
	var first model.InteractiveCommand
	b := scope.Scope
	e := tx.Where("session_id = ? AND execution_id = ? AND owner_id = ? AND team_id = ? AND fence = ?", b.SessionID, b.ExecutionID, b.OwnerID, b.TeamID, b.Fence).Order("sequence").Take(&first).Error
	if errors.Is(e, gorm.ErrRecordNotFound) {
		return NativeSessionView{}, ErrAmbiguous
	}
	if e != nil || !validCommand(first) || commandScope(first) != b || (commandID != uuid.Nil && first.ID != commandID) || first.Kind != messageKind || first.Sequence > c.LastCommandSequence || now.UnixMilli() >= first.RetainUntilMillis || r.LastEventSequence != c.LastSequence || r.Revision != 1 || p.Anchor != "" {
		return NativeSessionView{}, ErrDenied
	}
	if first.State != "acknowledged" {
		return NativeSessionView{}, ErrAmbiguous
	}
	next := r
	next.Revision++
	p.Anchor = runtimeMessageID(first.ID)
	next, e = j.keys.sealNative(next, p)
	if e != nil {
		return NativeSessionView{}, e
	}
	if e = nativeCAS(tx, r, next); e != nil {
		return NativeSessionView{}, e
	}
	return nativeView(next, p), nil
}

// AdvanceNativeAnchor requires exact ordered durable event receipts for all
// messages appended since the previous acknowledged checkpoint. The
// independently trusted bridge must have qualified the complete settled
// native snapshot (including idle marker); this check prevents skipping
// unacknowledged DB events or accepting foreign/stale native IDs.
func (j *Journal) AdvanceNativeAnchor(ctx context.Context, guard NativeGuard, a NativeAdvance) (NativeSessionView, error) {
	return j.advanceNativeAnchor(ctx, guard, "", a)
}
func (j *Journal) AdvanceBoundNativeAnchor(ctx context.Context, guard NativeGuard, runtimeID string, a NativeAdvance) (NativeSessionView, error) {
	if !nativeSessionID.MatchString(runtimeID) {
		return NativeSessionView{}, ErrDenied
	}
	return j.advanceNativeAnchor(ctx, guard, runtimeID, a)
}
func (j *Journal) advanceNativeAnchor(ctx context.Context, guard NativeGuard, runtimeID string, a NativeAdvance) (NativeSessionView, error) {
	var out NativeSessionView
	if !a.valid() || (j.resumeActivity != nil && runtimeID == "") {
		return out, ErrDenied
	}
	e := j.transaction(ctx, func(tx *gorm.DB) error {
		scope, now, c, e := j.nativeContext(tx, guard, false)
		if e != nil {
			return e
		}
		r, e := nativeLookup(tx, scope)
		if e != nil || r.State != "bound" || now.UnixMilli() >= r.RetainUntilMillis || r.LastEventSequence > c.LastSequence || r.LastEventSequence < c.ReplayFloor {
			return ErrDenied
		}
		p, e := j.keys.openNative(r, scope)
		if e != nil {
			return e
		}
		if runtimeID != "" && p.RuntimeID != runtimeID {
			return ErrDenied
		}
		tag, e := j.keys.nativeAdvanceTag(r, a)
		if e != nil {
			return e
		}
		// Exact lost ACK replay returns current metadata only. It cannot
		// advance twice or replace the earlier ordered receipt list.
		if a.Revision < math.MaxInt64 && r.Revision == a.Revision+1 && p.Anchor == a.NewAnchor && hmac.Equal([]byte(tag), []byte(r.AdvanceTag)) {
			out = nativeView(r, p)
			return nil
		}
		if e = j.activityAllowsNew(tx, scope.Scope, c); e != nil {
			return e
		}
		if r.Revision != a.Revision || r.Revision == math.MaxInt64 || p.Anchor != a.OldAnchor || r.LastEventSequence < c.ReplayFloor ||
			c.LastSequence-r.LastEventSequence != int64(len(a.Receipts)) {
			return ErrConflict
		}
		b := scope.Scope
		for i, receipt := range a.Receipts {
			if receipt.Sequence != r.LastEventSequence+int64(i)+1 || receipt.MessageID == a.NewAnchor {
				return ErrConflict
			}
			var row model.InteractiveEvent
			if tx.Take(&row, "session_id = ? AND sequence = ? AND execution_id = ? AND owner_id = ? AND team_id = ? AND fence = ?", b.SessionID, receipt.Sequence, b.ExecutionID, b.OwnerID, b.TeamID, b.Fence).Error != nil {
				return ErrConflict
			}
			event, e := fromModel(row)
			if e != nil || event.Scope != b || !event.valid() || now.UnixMilli() >= event.ExpiresMillis {
				return ErrConflict
			}
			want, e := j.keys.sourceTag(row.KeyID, b, "assistant-message:"+receipt.MessageID)
			if e != nil || !hmac.Equal([]byte(want.Value), []byte(row.SourceTag)) {
				return ErrConflict
			}
		}
		next := r
		next.Revision++
		next.LastEventSequence = c.LastSequence
		next.AdvanceTag = tag
		p.Anchor = a.NewAnchor
		next, e = j.keys.sealNative(next, p)
		if e != nil {
			return e
		}
		if e = nativeCAS(tx, r, next); e != nil {
			return e
		}
		out = nativeView(next, p)
		return nil
	})
	if e != nil {
		return NativeSessionView{}, e
	}
	return out, nil
}

// PruneNativeSessions is a bounded trusted maintenance primitive. No raw
// native session or anchor ciphertext is opened. Terminal session and
// lease-free state must be positively established, and the monotonic
// event/command cursor is never removed or reset.
func (j *Journal) PruneNativeSessions(ctx context.Context, owner model.Scope, sessionID uuid.UUID) (int, error) {
	deleted := 0
	e := j.transaction(ctx, func(tx *gorm.DB) error {
		session, e := scopedSession(tx, sessionID, owner, false)
		if e != nil {
			return e
		}
		if session.Status != model.Succeeded && session.Status != model.Failed && session.Status != model.Cancelled {
			return ErrDenied
		}
		var active int64
		if tx.Model(&model.WorkerLease{}).Where("session_id = ? AND phase <> ?", sessionID, "terminal").Count(&active).Error != nil || active != 0 {
			return ErrDenied
		}
		c, e := cursor(tx, sessionID, owner, false)
		if e != nil {
			return e
		}
		now, e := capacity.Now(tx)
		if e != nil {
			return ErrUnavailable
		}
		var ids []uuid.UUID
		if tx.Model(&model.InteractiveNativeSession{}).Where("session_id = ? AND owner_id = ? AND team_id = ? AND execution_id = ? AND fence = ? AND retain_until_millis <= ?", sessionID, owner.Owner, owner.Team, c.ExecutionID, c.Fence, now.UnixMilli()).Order("retain_until_millis,execution_id").Limit(32).Pluck("execution_id", &ids).Error != nil {
			return ErrUnavailable
		}
		if len(ids) == 0 {
			return nil
		}
		res := tx.Where("session_id = ? AND owner_id = ? AND team_id = ? AND execution_id = ? AND fence = ? AND execution_id IN ? AND retain_until_millis <= ?", sessionID, owner.Owner, owner.Team, c.ExecutionID, c.Fence, ids, now.UnixMilli()).Delete(&model.InteractiveNativeSession{})
		if res.Error != nil || res.RowsAffected != int64(len(ids)) {
			return ErrUnavailable
		}
		deleted = int(res.RowsAffected)
		return nil
	})
	if e != nil {
		return 0, e
	}
	return deleted, nil
}
