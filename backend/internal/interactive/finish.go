package interactive

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const finishReadyLife = 45 * time.Second

// FinishChallenge is only returned to the authenticated trusted bridge.
// Raw anchor stays private. It must observe the newest actual native
// snapshot and positive idle marker after obtaining this exact version.
type FinishChallenge struct {
	NativeRevision, EventSequence, CommandSequence int64
	Anchor                                         string
}

func (c FinishChallenge) valid() bool {
	return c.NativeRevision >= 3 && c.EventSequence >= 0 && c.CommandSequence > 0 && nativeMessageID.MatchString(c.Anchor) && !strings.HasPrefix(c.Anchor, "msg_dg_")
}

type FinishStatus struct {
	ReadyID       uuid.UUID
	RequestID     *uuid.UUID
	State         string
	ExpiresMillis int64
}
type FinishProbe struct {
	Challenge FinishChallenge
	Status    *FinishStatus
}

func (FinishChallenge) String() string   { return "[private native finish challenge]" }
func (FinishChallenge) GoString() string { return "[private native finish challenge]" }

func finishScope(r model.InteractiveFinish) NativeScope {
	return NativeScope{Scope{r.SessionID, r.ExecutionID, r.OwnerID, r.TeamID, r.Fence}, r.GrantGeneration}
}
func validFinish(r model.InteractiveFinish) bool {
	if !finishScope(r).valid() || r.ReadyID == uuid.Nil || r.NativeRevision < 3 || r.EventSequence < 0 || r.CommandSequence <= 0 || !validTag(r.CheckpointTag) || r.ReadyMillis <= 0 || r.ExpiresMillis <= r.ReadyMillis || r.ExpiresMillis-r.ReadyMillis > finishReadyLife.Milliseconds() || r.RetainUntilMillis <= r.ExpiresMillis {
		return false
	}
	switch r.State {
	case "ready":
		return r.RequestID == nil && r.RequestedMillis == 0 && r.AcceptedMillis == 0 && r.AcceptDigest == ""
	case "requested":
		return r.RequestID != nil && *r.RequestID != uuid.Nil && r.RequestedMillis >= r.ReadyMillis && r.RequestedMillis < r.ExpiresMillis && r.AcceptedMillis == 0 && r.AcceptDigest == ""
	case "accepted":
		return r.RequestID != nil && *r.RequestID != uuid.Nil && r.RequestedMillis >= r.ReadyMillis && r.AcceptedMillis >= r.RequestedMillis && r.AcceptedMillis < r.ExpiresMillis && validTag(r.AcceptDigest)
	default:
		return false
	}
}
func finishStatus(r model.InteractiveFinish) FinishStatus {
	return FinishStatus{r.ReadyID, r.RequestID, r.State, r.ExpiresMillis}
}
func verifyAcceptedProof(tx *gorm.DB, f model.InteractiveFinish) error {
	if f.State != "accepted" || !validFinish(f) {
		return ErrDenied
	}
	var grant model.InteractiveRuntimeGrant
	if tx.Select("installation").Take(&grant, "execution_id = ? AND generation = ?", f.ExecutionID, f.GrantGeneration).Error != nil {
		return ErrDenied
	}
	var proof model.InteractiveFinishProof
	if tx.Take(&proof, "execution_id = ?", f.ExecutionID).Error != nil || proof != finishProof(f, grant.Installation) {
		return ErrDenied
	}
	return nil
}
func finishLookup(tx *gorm.DB, s NativeScope) (model.InteractiveFinish, error) {
	var r model.InteractiveFinish
	e := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&r, "execution_id = ?", s.Scope.ExecutionID).Error
	if errors.Is(e, gorm.ErrRecordNotFound) {
		return r, e
	}
	if e != nil || !validFinish(r) || finishScope(r) != s {
		return r, ErrDenied
	}
	return r, nil
}

// finishAllowsNewActivity is called inside each normal journal mutation's
// transaction. Ready evidence may become stale as new messages arrive,
// but once the owner explicitly requests finish no new commands,
// permissions, model attempts or output can be admitted.
func finishAllowsNewActivity(tx *gorm.DB, scope Scope) error {
	if e := suspendAllowsActivity(tx, scope); e != nil {
		return e
	}
	return finishAllowsCurrentActivity(tx, scope)
}

// Caller has already applied the appropriate ordinary or activated
// suspension freeze gate under the same policy/session/lease lock.
func finishAllowsCurrentActivity(tx *gorm.DB, scope Scope) error {
	var r model.InteractiveFinish
	e := tx.Take(&r, "execution_id = ?", scope.ExecutionID).Error
	if errors.Is(e, gorm.ErrRecordNotFound) {
		return nil
	}
	if e != nil || !validFinish(r) || finishScope(r).Scope != scope || r.State != "ready" {
		return ErrDenied
	}
	return nil
}

// CheckInteractiveActivity is usable only inside a trusted control
// transaction (the dedicated inference gate). It is not owner auth.
func CheckInteractiveActivity(tx *gorm.DB, scope Scope) error {
	return finishAllowsNewActivity(tx, scope)
}

func noOutstandingFinishActivity(tx *gorm.DB, s Scope) error {
	var n int64
	if tx.Model(&model.InteractiveCommand{}).Where("execution_id = ? AND state <> ?", s.ExecutionID, "acknowledged").Count(&n).Error != nil {
		return ErrUnavailable
	}
	if n != 0 {
		return ErrConflict
	}
	if tx.Table("interactive_permissions AS p").Joins("LEFT JOIN interactive_commands AS c ON c.session_id = p.session_id AND c.id = p.decision_id AND c.execution_id = p.execution_id AND c.owner_id = p.owner_id AND c.team_id = p.team_id AND c.fence = p.fence").Where("p.execution_id = ? AND (c.id IS NULL OR c.kind NOT IN ? OR c.state <> ?)", s.ExecutionID, []string{permissionOnceKind, permissionRejectKind}, "acknowledged").Count(&n).Error != nil {
		return ErrUnavailable
	}
	if n != 0 {
		return ErrConflict
	}
	if tx.Model(&model.InferenceAttempt{}).Where("execution_id = ? AND state = ?", s.ExecutionID, "authorized").Count(&n).Error != nil {
		return ErrUnavailable
	}
	if n != 0 {
		return ErrConflict
	}
	return nil
}
func (j *Journal) finishContext(tx *gorm.DB, guard NativeGuard, runtimeID string) (NativeScope, time.Time, model.InteractiveCursor, model.InteractiveNativeSession, nativePayload, error) {
	s, now, c, e := j.nativeContext(tx, guard, false)
	var r model.InteractiveNativeSession
	var p nativePayload
	if e != nil {
		return s, now, c, r, p, e
	}
	r, e = nativeLookup(tx, s)
	if e != nil || r.State != "bound" || now.UnixMilli() >= r.RetainUntilMillis {
		return s, now, c, r, p, ErrDenied
	}
	p, e = j.keys.openNative(r, s)
	if e != nil {
		return s, now, c, r, p, e
	}
	if runtimeID != "" && p.RuntimeID != runtimeID {
		return s, now, c, r, p, ErrDenied
	}
	if r.LastEventSequence != c.LastSequence || r.LastEventSequence < c.ReplayFloor {
		return s, now, c, r, p, ErrConflict
	}
	ch := FinishChallenge{r.Revision, r.LastEventSequence, c.LastCommandSequence, p.Anchor}
	if !ch.valid() {
		return s, now, c, r, p, ErrConflict
	}
	if e = noOutstandingFinishActivity(tx, s.Scope); e != nil {
		return s, now, c, r, p, e
	}
	return s, now, c, r, p, nil
}
func matchFinishChallenge(r model.InteractiveNativeSession, c model.InteractiveCursor, p nativePayload, ch FinishChallenge) bool {
	return ch.valid() && ch.NativeRevision == r.Revision && ch.EventSequence == r.LastEventSequence && ch.CommandSequence == c.LastCommandSequence && ch.Anchor == p.Anchor
}
func matchFinishRecord(f model.InteractiveFinish, r model.InteractiveNativeSession, c model.InteractiveCursor) bool {
	return f.NativeRevision == r.Revision && f.EventSequence == r.LastEventSequence && f.CommandSequence == c.LastCommandSequence && f.CheckpointTag == r.PayloadTag
}

func (j *Journal) ProbeFinish(ctx context.Context, guard NativeGuard, runtimeID string) (*FinishProbe, error) {
	if !nativeSessionID.MatchString(runtimeID) {
		return nil, ErrDenied
	}
	var out *FinishProbe
	e := j.transaction(ctx, func(tx *gorm.DB) error {
		s, now, c, r, p, e := j.finishContext(tx, guard, runtimeID)
		if errors.Is(e, ErrConflict) {
			return nil
		}
		if e != nil {
			return e
		}
		if j.activitySuspendAllows(tx, s.Scope, c) != nil {
			return nil
		}
		q := FinishProbe{Challenge: FinishChallenge{r.Revision, r.LastEventSequence, c.LastCommandSequence, p.Anchor}}
		f, e := finishLookup(tx, s)
		if !errors.Is(e, gorm.ErrRecordNotFound) {
			if e != nil {
				return e
			}
			if matchFinishRecord(f, r, c) && (now.UnixMilli() < f.ExpiresMillis || f.State == "accepted") {
				if f.State == "accepted" && verifyAcceptedProof(tx, f) != nil {
					return ErrDenied
				}
				v := finishStatus(f)
				q.Status = &v
			} else if f.State != "ready" {
				return ErrConflict
			}
		}
		out = &q
		return nil
	})
	if e != nil {
		return nil, e
	}
	return out, nil
}

// ObserveIdle receives only a positive latest-idle witness from the same
// trusted bridge. The actual scope/checkpoint/command sequence are
// compared in the transaction, so an observation cannot authorize a
// concurrent new prompt. Recording ready is NEVER an owner finish.
func (j *Journal) ObserveIdle(ctx context.Context, guard NativeGuard, runtimeID string, ch FinishChallenge) (FinishStatus, error) {
	var out FinishStatus
	if !nativeSessionID.MatchString(runtimeID) || !ch.valid() {
		return out, ErrDenied
	}
	e := j.transaction(ctx, func(tx *gorm.DB) error {
		s, now, c, r, p, e := j.finishContext(tx, guard, runtimeID)
		if e != nil {
			return e
		}
		if j.activitySuspendAllows(tx, s.Scope, c) != nil {
			return ErrConflict
		}
		if !matchFinishChallenge(r, c, p, ch) {
			return ErrConflict
		}
		old, e := finishLookup(tx, s)
		exists := e == nil
		if exists {
			if matchFinishRecord(old, r, c) && now.UnixMilli() < old.ExpiresMillis {
				out = finishStatus(old)
				return nil
			}
			if old.State != "ready" || now.UnixMilli() >= old.RetainUntilMillis {
				return ErrConflict
			}
		} else if !errors.Is(e, gorm.ErrRecordNotFound) {
			return e
		}
		var grant model.InteractiveRuntimeGrant
		if tx.Take(&grant, "execution_id = ? AND generation = ?", s.Scope.ExecutionID, s.Generation).Error != nil {
			return ErrDenied
		}
		var lease model.WorkerLease
		if tx.Select("deadline").Take(&lease, "execution_id = ? AND fence = ?", s.Scope.ExecutionID, s.Scope.Fence).Error != nil {
			return ErrDenied
		}
		exp := now.Add(finishReadyLife)
		for _, cap := range []time.Time{time.UnixMilli(grant.ExpiresMillis), lease.Deadline} {
			if cap.Before(exp) {
				exp = cap
			}
		}
		retain := now.UnixMilli() + maxRetention
		if exists {
			retain = old.RetainUntilMillis
		}
		rid, e := uuid.NewRandom()
		if e != nil {
			return ErrUnavailable
		}
		f := model.InteractiveFinish{ExecutionID: s.Scope.ExecutionID, SessionID: s.Scope.SessionID, OwnerID: s.Scope.OwnerID, TeamID: s.Scope.TeamID, Fence: s.Scope.Fence, GrantGeneration: s.Generation, ReadyID: rid, State: "ready", NativeRevision: r.Revision, EventSequence: r.LastEventSequence, CommandSequence: c.LastCommandSequence, CheckpointTag: r.PayloadTag, ReadyMillis: now.UnixMilli(), ExpiresMillis: exp.UnixMilli(), RetainUntilMillis: retain}
		if !validFinish(f) {
			return ErrConflict
		}
		if exists {
			res := tx.Model(&model.InteractiveFinish{}).Where("execution_id = ? AND ready_id = ? AND state = ?", old.ExecutionID, old.ReadyID, "ready").Updates(map[string]any{"ready_id": f.ReadyID, "native_revision": f.NativeRevision, "event_sequence": f.EventSequence, "command_sequence": f.CommandSequence, "checkpoint_tag": f.CheckpointTag, "ready_millis": f.ReadyMillis, "expires_millis": f.ExpiresMillis})
			if res.Error != nil || res.RowsAffected != 1 {
				return ErrUnavailable
			}
		} else if tx.Create(&f).Error != nil {
			return ErrUnavailable
		}
		out = finishStatus(f)
		return nil
	})
	if e != nil {
		return FinishStatus{}, e
	}
	return out, nil
}

func ownerFinishGuard(guard MessageOwnerGuard) NativeGuard {
	return func(tx *gorm.DB) (NativeScope, error) {
		if guard == nil {
			return NativeScope{}, ErrDenied
		}
		s, e := guard(tx)
		if e != nil || !s.valid() {
			return NativeScope{}, ErrDenied
		}
		var grant model.InteractiveRuntimeGrant
		if tx.Take(&grant, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ?", s.ExecutionID, s.SessionID, s.OwnerID, s.TeamID, s.Fence).Error != nil {
			return NativeScope{}, ErrDenied
		}
		return NativeScope{Scope: s, Generation: grant.Generation}, nil
	}
}

// ReadFinishStatus returns only an opaque owner status under the
// independently authorized current owner guard. No native identity,
// revision, connection or raw checkpoint is exposed to the UI.
func (j *Journal) ReadFinishStatus(ctx context.Context, guard MessageOwnerGuard) (*FinishStatus, error) {
	if guard == nil {
		return nil, ErrDenied
	}
	var out *FinishStatus
	e := j.transaction(ctx, func(tx *gorm.DB) error {
		s, now, c, r, _, e := j.finishContext(tx, ownerFinishGuard(guard), "")
		if errors.Is(e, ErrConflict) {
			return nil
		}
		if e != nil {
			return e
		}
		if j.activitySuspendAllows(tx, s.Scope, c) != nil {
			return nil
		}
		f, e := finishLookup(tx, s)
		if errors.Is(e, gorm.ErrRecordNotFound) {
			return nil
		}
		if e != nil {
			return e
		}
		if !matchFinishRecord(f, r, c) || (f.State == "ready" && now.UnixMilli() >= f.ExpiresMillis) {
			return nil
		}
		if f.State == "accepted" && verifyAcceptedProof(tx, f) != nil {
			return ErrDenied
		}
		v := finishStatus(f)
		out = &v
		return nil
	})
	if e != nil {
		return nil, e
	}
	return out, nil
}

// RequestFinish is an owner-side action with an exact opaque readiness
// identifier and idempotency ID. It commits before any bridge can stop
// the runtime. No new command can be admitted after the request wins.
func (j *Journal) RequestFinish(ctx context.Context, guard MessageOwnerGuard, readyID, requestID uuid.UUID) (FinishStatus, error) {
	var out FinishStatus
	if readyID == uuid.Nil || requestID == uuid.Nil || guard == nil {
		return out, ErrDenied
	}
	e := j.transaction(ctx, func(tx *gorm.DB) error {
		s, now, c, r, _, e := j.finishContext(tx, ownerFinishGuard(guard), "")
		if e != nil {
			return e
		}
		if j.activitySuspendAllows(tx, s.Scope, c) != nil {
			return ErrConflict
		}
		f, e := finishLookup(tx, s)
		if e != nil || f.ReadyID != readyID || !matchFinishRecord(f, r, c) {
			return ErrConflict
		}
		if f.State != "ready" {
			if f.RequestID != nil && *f.RequestID == requestID {
				if f.State == "accepted" && verifyAcceptedProof(tx, f) != nil {
					return ErrDenied
				}
				out = finishStatus(f)
				return nil
			}
			return ErrConflict
		}
		if now.UnixMilli() >= f.ExpiresMillis {
			return ErrConflict
		}
		res := tx.Model(&model.InteractiveFinish{}).Where("execution_id = ? AND ready_id = ? AND state = ? AND request_id IS NULL", f.ExecutionID, f.ReadyID, "ready").Updates(map[string]any{"state": "requested", "request_id": requestID, "requested_millis": now.UnixMilli()})
		if res.Error != nil || res.RowsAffected != 1 {
			return ErrUnavailable
		}
		f.State = "requested"
		f.RequestID = &requestID
		f.RequestedMillis = now.UnixMilli()
		out = finishStatus(f)
		return nil
	})
	if e != nil {
		return FinishStatus{}, e
	}
	return out, nil
}

// AcceptFinish is NOT an action request from the native server. Only a
// current bridge may attest exact settled state after reading the explicit
// owner request and rechecking the native snapshot and pending permissions.
// It commits immutable positive finish evidence AND a nonsecret opaque
// workspace proof in the same transaction before returning any permission
// to terminate successfully. A lost ACK can read the prior exact receipt.
func (j *Journal) AcceptFinish(ctx context.Context, guard NativeGuard, runtimeID string, ch FinishChallenge, readyID, requestID uuid.UUID) (FinishStatus, error) {
	var out FinishStatus
	if !nativeSessionID.MatchString(runtimeID) || !ch.valid() || readyID == uuid.Nil || requestID == uuid.Nil {
		return out, ErrDenied
	}
	e := j.transaction(ctx, func(tx *gorm.DB) error {
		s, now, c, r, p, e := j.finishContext(tx, guard, runtimeID)
		if e != nil {
			return e
		}
		if j.activitySuspendAllows(tx, s.Scope, c) != nil {
			return ErrConflict
		}
		if !matchFinishChallenge(r, c, p, ch) {
			return ErrConflict
		}
		f, e := finishLookup(tx, s)
		if e != nil || f.ReadyID != readyID || f.RequestID == nil || *f.RequestID != requestID || !matchFinishRecord(f, r, c) {
			return ErrConflict
		}
		var grant model.InteractiveRuntimeGrant
		if tx.Take(&grant, "execution_id = ? AND generation = ?", f.ExecutionID, f.GrantGeneration).Error != nil {
			return ErrDenied
		}
		if f.State == "accepted" {
			var proof model.InteractiveFinishProof
			expected := finishProof(f, grant.Installation)
			if tx.Take(&proof, "execution_id = ?", f.ExecutionID).Error != nil || proof != expected {
				return ErrDenied
			}
			out = finishStatus(f)
			return nil
		}
		if f.State != "requested" || now.UnixMilli() >= f.ExpiresMillis {
			return ErrConflict
		}
		keys, ok := j.keys.keys[r.KeyID]
		if !ok {
			return ErrUnavailable
		}
		f.AcceptedMillis = now.UnixMilli()
		f.AcceptDigest = keyedTag(keys.nativeContent, struct {
			Format                             string
			Scope                              NativeScope
			Ready, Request                     uuid.UUID
			Checkpoint                         string
			Revision, Event, Command, Accepted int64
		}{"delegrove:interactive-finish:v1", s, f.ReadyID, requestID, f.CheckpointTag, f.NativeRevision, f.EventSequence, f.CommandSequence, f.AcceptedMillis})
		f.State = "accepted"
		if !validFinish(f) {
			return ErrUnavailable
		}
		res := tx.Model(&model.InteractiveFinish{}).Where("execution_id = ? AND ready_id = ? AND request_id = ? AND state = ?", f.ExecutionID, readyID, requestID, "requested").Updates(map[string]any{"state": "accepted", "accepted_millis": f.AcceptedMillis, "accept_digest": f.AcceptDigest})
		if res.Error != nil || res.RowsAffected != 1 {
			return ErrUnavailable
		}
		proof := finishProof(f, grant.Installation)
		if tx.Create(&proof).Error != nil {
			return ErrUnavailable
		}
		out = finishStatus(f)
		return nil
	})
	if e != nil {
		return FinishStatus{}, e
	}
	return out, nil
}

func finishProof(f model.InteractiveFinish, installation string) model.InteractiveFinishProof {
	return model.InteractiveFinishProof{ExecutionID: f.ExecutionID, SessionID: f.SessionID, OwnerID: f.OwnerID, TeamID: f.TeamID, Fence: f.Fence, GrantGeneration: f.GrantGeneration, Installation: installation, Digest: f.AcceptDigest, AcceptedMillis: f.AcceptedMillis}
}

// PruneFinishes is trusted bounded retention. A requested or accepted
// execution cannot lose its finish fence while it has a live lease. No
// checkpoint or monotonic cursor is reset.
func (j *Journal) PruneFinishes(ctx context.Context, owner model.Scope, sessionID uuid.UUID) (int, error) {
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
		if tx.Model(&model.InteractiveFinish{}).Where("session_id = ? AND owner_id = ? AND team_id = ? AND execution_id = ? AND fence = ? AND retain_until_millis <= ?", sessionID, owner.Owner, owner.Team, c.ExecutionID, c.Fence, now.UnixMilli()).Order("retain_until_millis,execution_id").Limit(32).Pluck("execution_id", &ids).Error != nil {
			return ErrUnavailable
		}
		if len(ids) == 0 {
			return nil
		}
		res := tx.Where("session_id = ? AND owner_id = ? AND team_id = ? AND execution_id = ? AND fence = ? AND execution_id IN ? AND retain_until_millis <= ?", sessionID, owner.Owner, owner.Team, c.ExecutionID, c.Fence, ids, now.UnixMilli()).Delete(&model.InteractiveFinish{})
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
