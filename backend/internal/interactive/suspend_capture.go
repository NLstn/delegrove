package interactive

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// The installed private agent mounts the PVC at /workspace and launches
// native OpenCode in its source directory. No raw export or workload
// parameter may select a different path for the candidate.
const privateCheckpointWorkspaceDirectory = "/workspace/source"

// SuspendCaptureReceipt is evidence only of encrypted candidate storage.
// It contains no native ID, anchor, source text, ciphertext or keyed tag.
// It does not authorize successful termination, cleanup, usage release,
// or restoration, and no installed workload endpoint uses it yet.
type SuspendCaptureReceipt struct {
	CheckpointID                  uuid.UUID
	CapturedMillis, ExpiresMillis int64
}

// matchingCheckpointEvents verifies that every nonempty assistant text
// projection in the qualified export matches the exact independently
// recorded source ID/content tag and monotonic journal sequence. This
// is deliberately stricter than trusting native text even with a valid
// idle anchor. Tool details are qualified separately by the native schema;
// they are not replayed as current tool calls. No expired/pruned/mixed
// history may be silently substituted. Return the earliest event expiry.
func (k *Keyring) matchingCheckpointEvents(tx *gorm.DB, scope Scope, c model.InteractiveCursor, canonical []byte, now time.Time) (int64, error) {
	return k.matchingCheckpointEventScope(tx, scope, c, canonical, now, false)
}

func (k *Keyring) matchingCheckpointEventScope(tx *gorm.DB, scope Scope, c model.InteractiveCursor, canonical []byte, now time.Time, rootOnly bool) (int64, error) {
	if c.ReplayFloor != 0 || c.LastSequence <= 0 || c.LastSequence > maxCheckpointMessages {
		return 0, ErrUnavailable
	}
	v, e := checkpointJSON(canonical)
	if e != nil {
		return 0, e
	}
	m, ok := v.(map[string]any)
	if !ok {
		return 0, ErrUnavailable
	}
	msgs, ok := m["messages"].([]any)
	if !ok {
		return 0, ErrUnavailable
	}
	root := tx.Where("session_id = ?", scope.SessionID)
	if rootOnly {
		root = root.Where("execution_id = ?", scope.ExecutionID)
	}
	var rows []model.InteractiveEvent
	if e = root.Order("sequence").Limit(maxCheckpointMessages + 1).Find(&rows).Error; e != nil || int64(len(rows)) != c.LastSequence {
		return 0, ErrUnavailable
	}
	defer func() {
		for i := range rows {
			clear(rows[i].Ciphertext)
		}
	}()
	earliest := now.UnixMilli() + maxRetention
	index := 0
	for _, msg := range msgs {
		data, ok := msg.(map[string]any)
		if !ok {
			return 0, ErrUnavailable
		}
		if data["type"] != "assistant" {
			continue
		}
		id, ok := data["id"].(string)
		if !ok {
			return 0, ErrUnavailable
		}
		parts, ok := data["content"].([]any)
		if !ok {
			return 0, ErrUnavailable
		}
		var projection []string
		for _, raw := range parts {
			p, ok := raw.(map[string]any)
			if !ok {
				return 0, ErrUnavailable
			}
			if p["type"] != "text" {
				continue
			}
			t, ok := p["text"].(string)
			if !ok {
				return 0, ErrUnavailable
			}
			projection = append(projection, t)
		}
		if len(projection) == 0 {
			continue
		}
		if index >= len(rows) {
			return 0, ErrUnavailable
		}
		row := rows[index]
		r, e := fromModel(row)
		if e != nil || r.Scope != scope || r.Sequence != int64(index+1) || !k.MatchesCompletedText(r, scope, "assistant-message:"+id, projection, now) {
			return 0, ErrUnavailable
		}
		earliest = min(earliest, r.ExpiresMillis)
		index++
	}
	if index != len(rows) {
		return 0, ErrUnavailable
	}
	return earliest, nil
}

// CaptureSuspendCheckpoint receives only a bounded export from a trusted
// currently authenticated native bridge. The supplied guard and canaries
// must come from the live control authorization, never from the export.
// Independently reconstruct the exact admitted prompt history, assistant
// event evidence, native scope/anchor, pinned model and fixed source path
// under the same policy/session/lease transaction. Encrypt before writing.
// No installed route, native termination, reclaim or Resume is enabled.
func (j *Journal) CaptureSuspendCheckpoint(ctx context.Context, guard NativeGuard, runtimeID string, requestID, checkpointID uuid.UUID, raw []byte, canaries [][]byte) (SuspendCaptureReceipt, error) {
	var out SuspendCaptureReceipt
	if guard == nil || !nativeSessionID.MatchString(runtimeID) || requestID == uuid.Nil || checkpointID == uuid.Nil || len(raw) == 0 || len(raw) > NativeCheckpointLimit || len(canaries) == 0 {
		return out, ErrDenied
	}
	e := j.transaction(ctx, func(tx *gorm.DB) error {
		s, now, c, r, p, e := j.finishContext(tx, guard, runtimeID)
		if e != nil {
			return e
		}
		f, e := finishLookup(tx, s)
		if e != nil || f.State != "ready" || !matchFinishRecord(f, r, c) {
			return ErrConflict
		}
		intent, e := suspendLookup(tx, s)
		if e != nil || intent.RequestID != requestID || intent.CheckpointID != checkpointID || intent.ReadyID != f.ReadyID ||
			intent.NativeRevision != r.Revision || intent.EventSequence != c.LastSequence || intent.CommandSequence != c.LastCommandSequence || intent.CheckpointTag != r.PayloadTag || intent.ReadyMillis != f.ReadyMillis || intent.ReadyExpiresMillis != f.ExpiresMillis {
			return ErrConflict
		}
		var grant model.InteractiveRuntimeGrant
		if tx.Take(&grant, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND generation = ?", s.Scope.ExecutionID, s.Scope.SessionID, s.Scope.OwnerID, s.Scope.TeamID, s.Scope.Fence, s.Generation).Error != nil ||
			!j.keys.verifySuspend(intent, grant.ModelPin()) {
			return ErrDenied
		}
		history, e := j.keys.reconstructCheckpointPrompts(tx, s.Scope, c.LastCommandSequence, now)
		if e != nil {
			return e
		}
		expected := NativeCheckpointExpectation{Scope: s, CheckpointID: checkpointID, RuntimeID: p.RuntimeID, Anchor: p.Anchor, ModelAlias: grant.ModelAlias, WorkspaceDirectory: privateCheckpointWorkspaceDirectory, Prompts: history.Prompts}
		canonical, e := QualifyNativeCheckpoint(raw, expected, canaries)
		if e != nil {
			return e
		}
		defer clear(canonical)
		eventExpiry, e := j.keys.matchingCheckpointEvents(tx, s.Scope, c, canonical, now)
		if e != nil {
			return e
		}
		expiry := min(intent.RetainUntilMillis, history.RetainUntilMillis, eventExpiry, r.RetainUntilMillis)
		if expiry <= now.UnixMilli() {
			return ErrConflict
		}
		var row model.InteractiveNativeCheckpoint
		e = tx.Take(&row, "execution_id = ?", s.Scope.ExecutionID).Error
		if e == nil {
			// The first successful immutable receipt may be recovered
			// after capture timeout, but only under current authorization
			// and exact authenticated content. Never insert after timeout.
			record, ok := checkpointRecord(row)
			defer clear(row.Ciphertext)
			defer clear(record.Ciphertext)
			if !ok || record.Scope != s || record.CheckpointID != checkpointID || record.CreatedMillis < intent.ReservedMillis || record.CreatedMillis >= intent.CaptureByMillis || record.ExpiresMillis != expiry ||
				!j.keys.MatchesNativeCheckpoint(record, canonical, expected, now, canaries) {
				return ErrConflict
			}
			out = SuspendCaptureReceipt{record.CheckpointID, record.CreatedMillis, record.ExpiresMillis}
			return nil
		}
		if !errors.Is(e, gorm.ErrRecordNotFound) {
			return ErrUnavailable
		}
		if now.UnixMilli() < intent.ReservedMillis || now.UnixMilli() >= intent.CaptureByMillis {
			return ErrConflict
		}
		record, e := j.keys.PersistNativeCheckpointCandidate(tx, canonical, expected, now, time.UnixMilli(expiry), canaries)
		if e != nil {
			return e
		}
		defer clear(record.Ciphertext)
		if record.Scope != s || record.CheckpointID != checkpointID || record.CreatedMillis < intent.ReservedMillis || record.CreatedMillis >= intent.CaptureByMillis || record.ExpiresMillis != expiry {
			return ErrConflict
		}
		out = SuspendCaptureReceipt{record.CheckpointID, record.CreatedMillis, record.ExpiresMillis}
		return nil
	})
	if e != nil {
		return SuspendCaptureReceipt{}, e
	}
	return out, nil
}
