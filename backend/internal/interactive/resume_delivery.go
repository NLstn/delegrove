package interactive

import (
	"crypto/hmac"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
)

const nativeDeliveryLife = 30 * time.Second

func (k *Keyring) resumeDeliveryTag(r model.InteractiveResumeDelivery, pin model.InteractiveModelPin) string {
	if k == nil || !pin.Valid() {
		return ""
	}
	keys, ok := k.keys[r.KeyID]
	if !ok {
		return ""
	}
	return keyedTag(keys.nativeContent, struct {
		Format                                  string
		Scope                                   NativeScope
		Predecessor, Checkpoint, Delivery       uuid.UUID
		Intent, Native, Input, Stage, Wire, Key string
		Bytes, Reserved, Expires                int64
		Pin                                     model.InteractiveModelPin
	}{"delegrove:interactive-native-resume-delivery:v1", NativeScope{Scope{r.SessionID, r.ExecutionID, r.OwnerID, r.TeamID, r.Fence}, r.GrantGeneration}, r.PredecessorExecutionID, r.CheckpointID, r.DeliveryID, r.IntentTag, r.NativeContentTag, r.InputDigest, r.StageDigest, r.WireSHA256, r.KeyID, r.WireBytes, r.ReservedMillis, r.ExpiresMillis, pin})
}

func (k *Keyring) validResumeDelivery(r model.InteractiveResumeDelivery, pin model.InteractiveModelPin) bool {
	return (NativeScope{Scope{r.SessionID, r.ExecutionID, r.OwnerID, r.TeamID, r.Fence}, r.GrantGeneration}).valid() && r.PredecessorExecutionID != uuid.Nil && r.PredecessorExecutionID != r.ExecutionID && r.CheckpointID != uuid.Nil && r.DeliveryID != uuid.Nil && validTag(r.IntentTag) && validTag(r.NativeContentTag) && validTag(r.InputDigest) && validTag(r.StageDigest) && validTag(r.WireSHA256) && r.WireBytes > 0 && r.WireBytes <= NativeCheckpointLimit && r.ReservedMillis > 0 && r.ExpiresMillis > r.ReservedMillis && r.ExpiresMillis-r.ReservedMillis <= nativeDeliveryLife.Milliseconds() && r.KeyID != "" && validTag(r.DeliveryTag) && hmac.Equal([]byte(r.DeliveryTag), []byte(k.resumeDeliveryTag(r, pin)))
}

// ReserveNativeResumeDeliveryInTransaction requires the caller's exact
// current live successor and retained canonical proof in the same locked
// transaction. It commits an immutable, single spent reservation before
// any future wire write. There are deliberately no recovery/retry APIs,
// even if a response was lost. This does not admit a native session.
func (k *Keyring) ReserveNativeResumeDeliveryInTransaction(tx *gorm.DB, native StoppedSuspendEvidence, live runtimegrant.RuntimeGrantPin, pin model.InteractiveModelPin, bound env.WorkspaceResumeBinding, wire string, size int64) (model.InteractiveResumeDelivery, error) {
	var zero model.InteractiveResumeDelivery
	if k == nil || tx == nil || !live.Valid() || !pin.Valid() || !bound.Valid() || !native.Scope.valid() || !validTag(wire) || size <= 0 || size > NativeCheckpointLimit {
		return zero, ErrDenied
	}
	now, e := capacity.Now(tx)
	if e != nil || !live.Live(now) {
		return zero, ErrDenied
	}
	b := live.Binding
	old := native.Scope.Scope
	if b.Scope.SessionID != bound.SessionID || b.Scope.ExecutionID != bound.ExecutionID || b.Scope.Fence != bound.Fence || old.SessionID != b.Scope.SessionID || old.OwnerID != b.Scope.OwnerID || old.TeamID != b.Scope.TeamID || old.ExecutionID != bound.PredecessorExecutionID || old.Fence != bound.PredecessorFence || native.CheckpointID != bound.CheckpointID || native.Installation != b.Installation {
		return zero, ErrDenied
	}
	var intent model.InteractiveResumeIntent
	if tx.Take(&intent, "predecessor_execution_id = ? AND successor_execution_id = ?", old.ExecutionID, b.Scope.ExecutionID).Error != nil || !k.verifyResume(intent, pin) || resumeScope(intent) != native.Scope || intent.IntentTag != bound.IntentTag || intent.CheckpointID != native.CheckpointID || intent.NativeContentTag != native.NativeContentTag || intent.ReservationTag != native.ReservationTag || intent.AccessEpoch != b.AccessEpoch || intent.Installation != b.Installation {
		return zero, ErrDenied
	}
	var g model.InteractiveRuntimeGrant
	if tx.Take(&g, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND generation = ?", b.Scope.ExecutionID, b.Scope.SessionID, b.Scope.OwnerID, b.Scope.TeamID, b.Scope.Fence, live.Generation).Error != nil || g.ModelPin() != pin || g.InputDigest != b.InputDigest || g.CertificateDigest != b.CertificateDigest || g.PodID != b.PodID || g.HolderID != b.HolderID || g.ExpiresMillis != live.ExpiresMillis || g.AccessEpoch != b.AccessEpoch {
		return zero, ErrDenied
	}
	reserved := now.UnixMilli()
	expiry := min(reserved+nativeDeliveryLife.Milliseconds(), intent.ExpiresMillis, native.RetainUntilMillis, live.ExpiresMillis)
	if expiry <= reserved {
		return zero, ErrDenied
	}
	var prior int64
	if tx.Model(&model.InteractiveResumeDelivery{}).Where("execution_id = ? OR checkpoint_id = ?", b.Scope.ExecutionID, bound.CheckpointID).Count(&prior).Error != nil || prior != 0 {
		return zero, ErrConflict
	}
	r := model.InteractiveResumeDelivery{ExecutionID: b.Scope.ExecutionID, SessionID: b.Scope.SessionID, OwnerID: b.Scope.OwnerID, TeamID: b.Scope.TeamID, Fence: b.Scope.Fence, PredecessorExecutionID: old.ExecutionID, CheckpointID: bound.CheckpointID, GrantGeneration: live.Generation, DeliveryID: uuid.New(), IntentTag: bound.IntentTag, NativeContentTag: native.NativeContentTag, InputDigest: b.InputDigest, StageDigest: bound.StageDigest, WireSHA256: wire, WireBytes: size, KeyID: k.active, ReservedMillis: reserved, ExpiresMillis: expiry}
	r.DeliveryTag = k.resumeDeliveryTag(r, pin)
	if !k.validResumeDelivery(r, pin) || tx.Create(&r).Error != nil {
		return zero, ErrConflict
	}
	return r, nil
}

// CheckNativeResumeDeliveryInTransaction rechecks the spent immutable row
// against the independently reauthenticated live grant and database time.
// It is local evidence only: a future wire sender also needs current
// source/retained proof and single-use local ownership of the candidate.
func (k *Keyring) CheckNativeResumeDeliveryInTransaction(tx *gorm.DB, r model.InteractiveResumeDelivery, live runtimegrant.RuntimeGrantPin, pin model.InteractiveModelPin) error {
	if tx == nil || !live.Valid() || !k.validResumeDelivery(r, pin) {
		return ErrDenied
	}
	b := live.Binding
	if r.ExecutionID != b.Scope.ExecutionID || r.SessionID != b.Scope.SessionID || r.OwnerID != b.Scope.OwnerID || r.TeamID != b.Scope.TeamID || r.Fence != b.Scope.Fence || r.GrantGeneration != live.Generation || r.InputDigest != b.InputDigest {
		return ErrDenied
	}
	now, e := capacity.Now(tx)
	if e != nil || !live.Live(now) || now.UnixMilli() < r.ReservedMillis || now.UnixMilli() >= r.ExpiresMillis {
		return ErrDenied
	}
	var stored model.InteractiveResumeDelivery
	if tx.Take(&stored, "execution_id = ?", r.ExecutionID).Error != nil || stored != r || !k.validResumeDelivery(stored, pin) {
		return ErrDenied
	}
	return nil
}
