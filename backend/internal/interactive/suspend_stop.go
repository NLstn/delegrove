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

const suspendStopLife = 15 * time.Second

// SuspendStopAuthorization is only a short-lived authorization to ask
// the presently authenticated native runtime to exit cleanly. This is
// not an exit, collection, reclamation, quota settlement or resume receipt.
type SuspendStopAuthorization struct {
	CheckpointID                   uuid.UUID
	AuthorizedMillis, StopByMillis int64
}

func suspendStopScope(r model.InteractiveSuspendStopProof) NativeScope {
	return NativeScope{Scope{r.SessionID, r.ExecutionID, r.OwnerID, r.TeamID, r.Fence}, r.GrantGeneration}
}

func validSuspendStop(r model.InteractiveSuspendStopProof) bool {
	return suspendStopScope(r).valid() && r.CheckpointID != uuid.Nil && r.RequestID != uuid.Nil &&
		r.Installation != "" && r.KeyID != "" && validTag(r.IntentTag) && validTag(r.NativeTag) && validTag(r.StopTag) &&
		r.CapturedMillis > 0 && r.AuthorizedMillis >= r.CapturedMillis &&
		r.StopByMillis > r.AuthorizedMillis && r.StopByMillis-r.AuthorizedMillis <= suspendStopLife.Milliseconds() &&
		r.RetainUntilMillis >= r.StopByMillis && r.RetainUntilMillis-r.CapturedMillis <= maxRetention
}

func (k *Keyring) suspendStopTag(r model.InteractiveSuspendStopProof, pin model.InteractiveModelPin) string {
	if k == nil || !pin.Valid() {
		return ""
	}
	keys, ok := k.keys[r.KeyID]
	if !ok {
		return ""
	}
	return keyedTag(keys.nativeContent, struct {
		Format                                                            string
		Scope                                                             NativeScope
		CheckpointID, RequestID                                           uuid.UUID
		Installation, IntentTag, NativeTag, KeyID                         string
		CapturedMillis, AuthorizedMillis, StopByMillis, RetainUntilMillis int64
		Pin                                                               model.InteractiveModelPin
	}{"delegrove:interactive-suspend-stop:v1", suspendStopScope(r), r.CheckpointID, r.RequestID, r.Installation, r.IntentTag, r.NativeTag, r.KeyID, r.CapturedMillis, r.AuthorizedMillis, r.StopByMillis, r.RetainUntilMillis, pin})
}

// AuthorizeSuspendStop is a private control primitive with no installed
// endpoint. The caller must be the current trusted native bridge, and
// must positively observe the latest successful idle and absence of
// pending native activity AFTER receiving the exact durable capture
// receipt. The independently authorized live guard is rechecked inside
// the locked transaction. A capture alone never permits stopping.
//
// Exact retries recover the same unexpired authorization only, after
// rechecking retained checkpoint authenticity and current access. An
// expired reservation or stop authorization must never reopen admission
// or be renewed. No callback or signal is sent by this primitive.
func (j *Journal) AuthorizeSuspendStop(ctx context.Context, guard NativeGuard, runtimeID string, requestID uuid.UUID, captured SuspendCaptureReceipt, ch FinishChallenge, canaries [][]byte) (SuspendStopAuthorization, error) {
	var out SuspendStopAuthorization
	if guard == nil || !nativeSessionID.MatchString(runtimeID) || requestID == uuid.Nil || captured.CheckpointID == uuid.Nil ||
		captured.CapturedMillis <= 0 || captured.ExpiresMillis <= captured.CapturedMillis || !ch.valid() || len(canaries) == 0 {
		return out, ErrDenied
	}
	e := j.transaction(ctx, func(tx *gorm.DB) error {
		s, now, c, r, p, e := j.finishContext(tx, guard, runtimeID)
		if e != nil {
			return e
		}
		if !matchFinishChallenge(r, c, p, ch) {
			return ErrConflict
		}
		f, e := finishLookup(tx, s)
		if e != nil || f.State != "ready" || !matchFinishRecord(f, r, c) {
			return ErrConflict
		}
		intent, e := suspendLookup(tx, s)
		if e != nil || intent.RequestID != requestID || intent.CheckpointID != captured.CheckpointID || intent.ReadyID != f.ReadyID ||
			intent.NativeRevision != r.Revision || intent.EventSequence != c.LastSequence || intent.CommandSequence != c.LastCommandSequence ||
			intent.CheckpointTag != r.PayloadTag || intent.ReadyMillis != f.ReadyMillis || intent.ReadyExpiresMillis != f.ExpiresMillis {
			return ErrConflict
		}
		var grant model.InteractiveRuntimeGrant
		if tx.Take(&grant, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND generation = ?", s.Scope.ExecutionID, s.Scope.SessionID, s.Scope.OwnerID, s.Scope.TeamID, s.Scope.Fence, s.Generation).Error != nil ||
			grant.Installation == "" || !j.keys.verifySuspend(intent, grant.ModelPin()) {
			return ErrDenied
		}
		var lease model.WorkerLease
		if tx.Select("deadline", "expires_at").Take(&lease, "execution_id = ? AND session_id = ? AND fence = ?", s.Scope.ExecutionID, s.Scope.SessionID, s.Scope.Fence).Error != nil {
			return ErrDenied
		}
		nowMS := now.UnixMilli()
		if nowMS < captured.CapturedMillis || nowMS >= intent.CaptureByMillis ||
			nowMS >= grant.ExpiresMillis || nowMS >= lease.Deadline.UnixMilli() || nowMS >= lease.ExpiresAt.UnixMilli() {
			return ErrConflict
		}
		// Recover the exact authenticated captured record; not merely its tag
		// or caller's receipt. Validate all current retained text/prompt evidence.
		history, e := j.keys.reconstructCheckpointPrompts(tx, s.Scope, c.LastCommandSequence, now)
		if e != nil {
			return e
		}
		expected := NativeCheckpointExpectation{Scope: s, CheckpointID: captured.CheckpointID, RuntimeID: p.RuntimeID, Anchor: p.Anchor, ModelAlias: grant.ModelAlias, WorkspaceDirectory: privateCheckpointWorkspaceDirectory, Prompts: history.Prompts}
		var candidate model.InteractiveNativeCheckpoint
		if tx.Take(&candidate, "execution_id = ?", s.Scope.ExecutionID).Error != nil {
			return ErrConflict
		}
		record, ok := checkpointRecord(candidate)
		defer clear(candidate.Ciphertext)
		defer clear(record.Ciphertext)
		if !ok || record.Scope != s || record.CheckpointID != captured.CheckpointID || record.CreatedMillis != captured.CapturedMillis ||
			record.CreatedMillis < intent.ReservedMillis || record.CreatedMillis >= intent.CaptureByMillis || record.ExpiresMillis != captured.ExpiresMillis {
			return ErrConflict
		}
		canonical, e := j.keys.OpenNativeCheckpoint(record, expected, now, canaries)
		if e != nil {
			return e
		}
		defer clear(canonical)
		eventExpiry, e := j.keys.matchingCheckpointEvents(tx, s.Scope, c, canonical, now)
		if e != nil {
			return e
		}
		retain := min(intent.RetainUntilMillis, history.RetainUntilMillis, eventExpiry, r.RetainUntilMillis)
		if retain != record.ExpiresMillis || retain <= nowMS {
			return ErrConflict
		}
		// Mutual exclusion is explicit, even if a corrupted finish row claims ready.
		var n int64
		if tx.Model(&model.InteractiveFinishProof{}).Where("execution_id = ?", s.Scope.ExecutionID).Count(&n).Error != nil || n != 0 {
			return ErrConflict
		}
		var old model.InteractiveSuspendStopProof
		e = tx.Take(&old, "execution_id = ?", s.Scope.ExecutionID).Error
		if e == nil {
			if !validSuspendStop(old) || suspendStopScope(old) != s || old.CheckpointID != record.CheckpointID || old.RequestID != requestID ||
				old.Installation != grant.Installation || old.IntentTag != intent.IntentTag || old.NativeTag != record.ContentTag ||
				old.CapturedMillis != record.CreatedMillis || old.RetainUntilMillis != retain || old.AuthorizedMillis > nowMS ||
				old.StopByMillis > intent.CaptureByMillis || old.StopByMillis > grant.ExpiresMillis || old.StopByMillis > lease.Deadline.UnixMilli() ||
				old.StopByMillis > lease.ExpiresAt.UnixMilli() || nowMS >= old.StopByMillis ||
				!hmac.Equal([]byte(old.StopTag), []byte(j.keys.suspendStopTag(old, grant.ModelPin()))) {
				return ErrConflict
			}
			out = SuspendStopAuthorization{old.CheckpointID, old.AuthorizedMillis, old.StopByMillis}
			return nil
		}
		if !errors.Is(e, gorm.ErrRecordNotFound) {
			return ErrUnavailable
		}
		stopBy := min(now.Add(suspendStopLife).UnixMilli(), intent.CaptureByMillis, grant.ExpiresMillis, lease.Deadline.UnixMilli(), lease.ExpiresAt.UnixMilli(), retain)
		proof := model.InteractiveSuspendStopProof{ExecutionID: s.Scope.ExecutionID, SessionID: s.Scope.SessionID, OwnerID: s.Scope.OwnerID, TeamID: s.Scope.TeamID, Fence: s.Scope.Fence, GrantGeneration: s.Generation, CheckpointID: record.CheckpointID, RequestID: requestID, Installation: grant.Installation, IntentTag: intent.IntentTag, NativeTag: record.ContentTag, KeyID: record.KeyID, CapturedMillis: record.CreatedMillis, AuthorizedMillis: nowMS, StopByMillis: stopBy, RetainUntilMillis: retain}
		proof.StopTag = j.keys.suspendStopTag(proof, grant.ModelPin())
		if !validSuspendStop(proof) {
			return ErrConflict
		}
		if e = tx.Create(&proof).Error; e != nil {
			return ErrUnavailable
		}
		out = SuspendStopAuthorization{proof.CheckpointID, proof.AuthorizedMillis, proof.StopByMillis}
		return nil
	})
	if e != nil {
		return SuspendStopAuthorization{}, e
	}
	return out, nil
}
