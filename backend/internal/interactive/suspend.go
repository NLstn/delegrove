package interactive

import (
	"context"
	"crypto/hmac"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

const suspendCaptureLife = 60 * time.Second

// SuspendReservation is opaque control-side evidence of a frozen quiet
// capture window. It does NOT mean the session is stopped, reclaimable,
// suspended, or resumable. No installed management endpoint uses it yet.
type SuspendReservation struct {
	ReadyID, RequestID, CheckpointID   uuid.UUID
	CaptureByMillis, RetainUntilMillis int64
}

func suspendScope(r model.InteractiveSuspendIntent) NativeScope {
	return NativeScope{Scope{r.SessionID, r.ExecutionID, r.OwnerID, r.TeamID, r.Fence}, r.GrantGeneration}
}
func validSuspend(r model.InteractiveSuspendIntent) bool {
	return suspendScope(r).valid() && r.ReadyID != uuid.Nil && r.RequestID != uuid.Nil && r.CheckpointID != uuid.Nil &&
		r.NativeRevision >= 3 && r.EventSequence >= 0 && r.CommandSequence > 0 && r.KeyID != "" && validTag(r.CheckpointTag) && validTag(r.IntentTag) &&
		r.ReadyMillis > 0 && r.ReadyExpiresMillis > r.ReadyMillis && r.ReadyExpiresMillis-r.ReadyMillis <= finishReadyLife.Milliseconds() &&
		r.ReservedMillis >= r.ReadyMillis && r.ReservedMillis < r.ReadyExpiresMillis &&
		r.CaptureByMillis > r.ReservedMillis && r.CaptureByMillis-r.ReservedMillis <= suspendCaptureLife.Milliseconds() &&
		r.RetainUntilMillis >= r.CaptureByMillis && r.RetainUntilMillis-r.ReservedMillis <= maxRetention
}
func (k *Keyring) suspendTag(r model.InteractiveSuspendIntent, pin model.InteractiveModelPin) string {
	if k == nil || !pin.Valid() {
		return ""
	}
	keys, ok := k.keys[r.KeyID]
	if !ok {
		return ""
	}
	// Explicit fields are required: the persistence model's JSON fields
	// are intentionally hidden. Use a distinct domain from finish evidence.
	return keyedTag(keys.nativeContent, struct {
		Format                                                                              string
		Scope                                                                               NativeScope
		ReadyID, RequestID, CheckpointID                                                    uuid.UUID
		NativeRevision, EventSequence, CommandSequence                                      int64
		KeyID, CheckpointTag                                                                string
		ReadyMillis, ReadyExpiresMillis, ReservedMillis, CaptureByMillis, RetainUntilMillis int64
		Pin                                                                                 model.InteractiveModelPin
	}{"delegrove:interactive-suspend-intent:v1", suspendScope(r), r.ReadyID, r.RequestID, r.CheckpointID, r.NativeRevision, r.EventSequence, r.CommandSequence, r.KeyID, r.CheckpointTag, r.ReadyMillis, r.ReadyExpiresMillis, r.ReservedMillis, r.CaptureByMillis, r.RetainUntilMillis, pin})
}
func (k *Keyring) verifySuspend(r model.InteractiveSuspendIntent, pin model.InteractiveModelPin) bool {
	return validSuspend(r) && hmac.Equal([]byte(r.IntentTag), []byte(k.suspendTag(r, pin)))
}
func suspendStatus(r model.InteractiveSuspendIntent) SuspendReservation {
	return SuspendReservation{r.ReadyID, r.RequestID, r.CheckpointID, r.CaptureByMillis, r.RetainUntilMillis}
}
func suspendLookup(tx *gorm.DB, s NativeScope) (model.InteractiveSuspendIntent, error) {
	var r model.InteractiveSuspendIntent
	e := tx.Take(&r, "execution_id = ?", s.Scope.ExecutionID).Error
	if errors.Is(e, gorm.ErrRecordNotFound) {
		return r, e
	}
	if e != nil || !validSuspend(r) || suspendScope(r) != s {
		return r, ErrDenied
	}
	return r, nil
}

// suspendAllowsActivity must run inside the same policy/session/lease
// transaction used by admission, native output and inference. Any
// reservation (including malformed, stale, or expired) fails closed.
// Never reopen admission because capture timed out or a response was lost.
func suspendAllowsActivity(tx *gorm.DB, scope Scope) error {
	var count int64
	if tx.Model(&model.InteractiveSuspendIntent{}).Where("execution_id = ? OR session_id = ?", scope.ExecutionID, scope.SessionID).Count(&count).Error != nil || count != 0 {
		return ErrDenied
	}
	return nil
}

// ReserveSuspend freezes a positively witnessed, exact quiet checkpoint
// before any native export. It does not send a request to the runtime.
// The trusted owner guard must independently authorize the current
// owner/source/lease/access context; this primitive has no installed route.
// A duplicate exact request may read its original reservation without
// renewing either deadline. Another request or Finish cannot win after it.
func (j *Journal) ReserveSuspend(ctx context.Context, guard MessageOwnerGuard, readyID, requestID uuid.UUID) (SuspendReservation, error) {
	var out SuspendReservation
	if guard == nil || readyID == uuid.Nil || requestID == uuid.Nil {
		return out, ErrDenied
	}
	e := j.transaction(ctx, func(tx *gorm.DB) error {
		s, now, c, r, _, e := j.finishContext(tx, ownerFinishGuard(guard), "")
		if e != nil {
			return e
		}
		f, e := finishLookup(tx, s)
		if e != nil || f.ReadyID != readyID || !matchFinishRecord(f, r, c) || f.State != "ready" {
			return ErrConflict
		}
		var grant model.InteractiveRuntimeGrant
		if tx.Take(&grant, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND generation = ?", s.Scope.ExecutionID, s.Scope.SessionID, s.Scope.OwnerID, s.Scope.TeamID, s.Scope.Fence, s.Generation).Error != nil || !grant.ModelPin().Valid() {
			return ErrDenied
		}
		old, e := suspendLookup(tx, s)
		if e == nil {
			if old.ReadyID != readyID || old.RequestID != requestID || old.NativeRevision != r.Revision || old.CommandSequence != c.LastCommandSequence || old.EventSequence != c.LastSequence || old.CheckpointTag != r.PayloadTag || old.ReadyMillis != f.ReadyMillis || old.ReadyExpiresMillis != f.ExpiresMillis || !j.keys.verifySuspend(old, grant.ModelPin()) {
				return ErrConflict
			}
			out = suspendStatus(old)
			return nil
		}
		if !errors.Is(e, gorm.ErrRecordNotFound) {
			return e
		}
		if suspendAllowsActivity(tx, s.Scope) != nil || now.UnixMilli() >= f.ExpiresMillis {
			return ErrConflict
		}
		// Authentication and exact retained high-water mark are checked
		// independently of any later untrusted native export. Discard
		// the transient prompts here; repeat under the capture transaction.
		history, e := j.keys.reconstructCheckpointPrompts(tx, s.Scope, c.LastCommandSequence, now)
		if e != nil {
			return ErrConflict
		}
		var lease model.WorkerLease
		if tx.Select("deadline", "expires_at").Take(&lease, "execution_id = ? AND session_id = ? AND fence = ?", s.Scope.ExecutionID, s.Scope.SessionID, s.Scope.Fence).Error != nil {
			return ErrDenied
		}
		reserved := now.UnixMilli()
		retain := min(reserved+maxRetention, history.RetainUntilMillis, r.RetainUntilMillis, f.RetainUntilMillis)
		captureBy := min(now.Add(suspendCaptureLife).UnixMilli(), grant.ExpiresMillis, lease.Deadline.UnixMilli(), lease.ExpiresAt.UnixMilli(), retain)
		if captureBy <= reserved {
			return ErrConflict
		}
		checkpoint, e := uuid.NewRandom()
		if e != nil {
			return ErrUnavailable
		}
		intent := model.InteractiveSuspendIntent{ExecutionID: s.Scope.ExecutionID, SessionID: s.Scope.SessionID, OwnerID: s.Scope.OwnerID, TeamID: s.Scope.TeamID, Fence: s.Scope.Fence, GrantGeneration: s.Generation, ReadyID: readyID, RequestID: requestID, CheckpointID: checkpoint, NativeRevision: r.Revision, EventSequence: c.LastSequence, CommandSequence: c.LastCommandSequence, KeyID: r.KeyID, CheckpointTag: r.PayloadTag, ReadyMillis: f.ReadyMillis, ReadyExpiresMillis: f.ExpiresMillis, ReservedMillis: reserved, CaptureByMillis: captureBy, RetainUntilMillis: retain}
		intent.IntentTag = j.keys.suspendTag(intent, grant.ModelPin())
		if !validSuspend(intent) {
			return ErrUnavailable
		}
		if tx.Create(&intent).Error != nil {
			return ErrUnavailable
		}
		out = suspendStatus(intent)
		return nil
	})
	if e != nil {
		return SuspendReservation{}, e
	}
	return out, nil
}

// SuspendProbe is only for the authenticated current native bridge. Its
// challenge lets the bridge check the latest actual successful idle
// marker before reading an export. It grants no successful stop authority.
type SuspendProbe struct {
	Reservation SuspendReservation
	Challenge   FinishChallenge
}

func (j *Journal) ProbeSuspend(ctx context.Context, guard NativeGuard, runtimeID string) (*SuspendProbe, error) {
	if guard == nil || !nativeSessionID.MatchString(runtimeID) {
		return nil, ErrDenied
	}
	var out *SuspendProbe
	e := j.transaction(ctx, func(tx *gorm.DB) error {
		s, _, c, r, p, e := j.finishContext(tx, guard, runtimeID)
		if errors.Is(e, ErrConflict) {
			return nil
		}
		if e != nil {
			return e
		}
		intent, e := suspendLookup(tx, s)
		if errors.Is(e, gorm.ErrRecordNotFound) {
			return nil
		}
		if e != nil {
			return e
		}
		f, e := finishLookup(tx, s)
		if e != nil || f.State != "ready" || !matchFinishRecord(f, r, c) || intent.ReadyID != f.ReadyID || intent.NativeRevision != r.Revision || intent.EventSequence != c.LastSequence || intent.CommandSequence != c.LastCommandSequence || intent.CheckpointTag != r.PayloadTag || intent.ReadyMillis != f.ReadyMillis || intent.ReadyExpiresMillis != f.ExpiresMillis {
			return ErrConflict
		}
		var grant model.InteractiveRuntimeGrant
		if tx.Take(&grant, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND generation = ?", s.Scope.ExecutionID, s.Scope.SessionID, s.Scope.OwnerID, s.Scope.TeamID, s.Scope.Fence, s.Generation).Error != nil || !j.keys.verifySuspend(intent, grant.ModelPin()) {
			return ErrDenied
		}
		out = &SuspendProbe{Reservation: suspendStatus(intent), Challenge: FinishChallenge{r.Revision, r.LastEventSequence, c.LastCommandSequence, p.Anchor}}
		return nil
	})
	if e != nil {
		return nil, e
	}
	return out, nil
}
