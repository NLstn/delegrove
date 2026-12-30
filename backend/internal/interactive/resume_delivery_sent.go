package interactive

import (
	"crypto/hmac"
	"github.com/google/uuid"
	"time"

	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
)

const nativeImportAckLife = 60 * time.Second

func (k *Keyring) resumeSentTag(r model.InteractiveResumeDeliverySent, pin model.InteractiveModelPin) string {
	if k == nil || !pin.Valid() {
		return ""
	}
	keys, ok := k.keys[r.KeyID]
	if !ok {
		return ""
	}
	return keyedTag(keys.nativeContent, struct {
		Format                   string
		Scope                    NativeScope
		Checkpoint, Delivery     uuid.UUID
		DeliveryTag, Header, Key string
		Sent, Confirm            int64
		Pin                      model.InteractiveModelPin
	}{"delegrove:interactive-native-resume-sent:v1", NativeScope{Scope{r.SessionID, r.ExecutionID, r.OwnerID, r.TeamID, r.Fence}, r.GrantGeneration}, r.CheckpointID, r.DeliveryID, r.DeliveryTag, r.HeaderSHA256, r.KeyID, r.SentMillis, r.ConfirmByMillis, pin})
}

func (k *Keyring) validResumeSent(r model.InteractiveResumeDeliverySent, d model.InteractiveResumeDelivery, pin model.InteractiveModelPin) bool {
	return k.validResumeDelivery(d, pin) && r.ExecutionID == d.ExecutionID && r.SessionID == d.SessionID && r.OwnerID == d.OwnerID && r.TeamID == d.TeamID && r.Fence == d.Fence && r.GrantGeneration == d.GrantGeneration && r.CheckpointID == d.CheckpointID && r.DeliveryID == d.DeliveryID && r.DeliveryTag == d.DeliveryTag && validTag(r.HeaderSHA256) && r.KeyID != "" && r.SentMillis >= d.ReservedMillis && r.SentMillis < d.ExpiresMillis && r.ConfirmByMillis > r.SentMillis && r.ConfirmByMillis-r.SentMillis <= nativeImportAckLife.Milliseconds() && validTag(r.SentTag) && hmac.Equal([]byte(r.SentTag), []byte(k.resumeSentTag(r, pin)))
}

// MarkNativeResumeDeliverySentInTransaction may be called only by the
// trusted sender after the actual complete body write and independent
// fresh authorization. It is an insert-only witness, NOT proof of
// receipt/import. On uncertain commit the footer must not be sent.
func (k *Keyring) MarkNativeResumeDeliverySentInTransaction(tx *gorm.DB, d model.InteractiveResumeDelivery, live runtimegrant.RuntimeGrantPin, pin model.InteractiveModelPin, header string) (model.InteractiveResumeDeliverySent, error) {
	var zero model.InteractiveResumeDeliverySent
	if !validTag(header) || k.CheckNativeResumeDeliveryInTransaction(tx, d, live, pin) != nil {
		return zero, ErrDenied
	}
	now, e := capacity.Now(tx)
	if e != nil {
		return zero, ErrDenied
	}
	ms := now.UnixMilli()
	var intent model.InteractiveResumeIntent
	if tx.Take(&intent, "predecessor_execution_id = ? AND successor_execution_id = ?", d.PredecessorExecutionID, d.ExecutionID).Error != nil || !k.verifyResume(intent, pin) || intent.IntentTag != d.IntentTag || intent.CheckpointID != d.CheckpointID || intent.NativeContentTag != d.NativeContentTag {
		return zero, ErrDenied
	}
	var prior int64
	if tx.Model(&model.InteractiveResumeDeliverySent{}).Where("execution_id = ? OR delivery_id = ?", d.ExecutionID, d.DeliveryID).Count(&prior).Error != nil || prior != 0 {
		return zero, ErrConflict
	}
	s := model.InteractiveResumeDeliverySent{ExecutionID: d.ExecutionID, SessionID: d.SessionID, OwnerID: d.OwnerID, TeamID: d.TeamID, Fence: d.Fence, GrantGeneration: d.GrantGeneration, CheckpointID: d.CheckpointID, DeliveryID: d.DeliveryID, DeliveryTag: d.DeliveryTag, HeaderSHA256: header, KeyID: k.active, SentMillis: ms, ConfirmByMillis: min(ms+nativeImportAckLife.Milliseconds(), intent.ExpiresMillis, live.ExpiresMillis)}
	s.SentTag = k.resumeSentTag(s, pin)
	if !k.validResumeSent(s, d, pin) || tx.Create(&s).Error != nil {
		return zero, ErrConflict
	}
	return s, nil
}

// CheckNativeResumeDeliverySentInTransaction rechecks the exact immutable
// reservation and positive sender proof for a later acknowledgement. The
// transfer reservation can have expired after a successful send; the
// separate short ACK deadline and current grant still apply. The caller
// must requalify current source/history and the actual native re-export.
func (k *Keyring) CheckNativeResumeDeliverySentInTransaction(tx *gorm.DB, d model.InteractiveResumeDelivery, s model.InteractiveResumeDeliverySent, live runtimegrant.RuntimeGrantPin, pin model.InteractiveModelPin) error {
	if tx == nil || !live.Valid() || !k.validResumeSent(s, d, pin) {
		return ErrDenied
	}
	b := live.Binding
	if d.ExecutionID != b.Scope.ExecutionID || d.SessionID != b.Scope.SessionID || d.OwnerID != b.Scope.OwnerID || d.TeamID != b.Scope.TeamID || d.Fence != b.Scope.Fence || d.GrantGeneration != live.Generation || d.InputDigest != b.InputDigest {
		return ErrDenied
	}
	now, e := capacity.Now(tx)
	if e != nil || !live.Live(now) || now.UnixMilli() < s.SentMillis || now.UnixMilli() >= s.ConfirmByMillis {
		return ErrDenied
	}
	var stored model.InteractiveResumeDelivery
	var sent model.InteractiveResumeDeliverySent
	if tx.Take(&stored, "execution_id = ?", d.ExecutionID).Error != nil || stored != d || tx.Take(&sent, "execution_id = ?", d.ExecutionID).Error != nil || sent != s || !k.validResumeSent(sent, stored, pin) {
		return ErrDenied
	}
	return nil
}
