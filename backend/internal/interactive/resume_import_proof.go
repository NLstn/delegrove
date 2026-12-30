package interactive

import (
	"crypto/hmac"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
)

func (k *Keyring) resumeImportTag(r model.InteractiveResumeImportProof, pin model.InteractiveModelPin) string {
	if k == nil || !pin.Valid() {
		return ""
	}
	keys, ok := k.keys[r.KeyID]
	if !ok {
		return ""
	}
	return keyedTag(keys.nativeContent, struct {
		Format                                              string
		Scope                                               NativeScope
		Checkpoint, Delivery                                uuid.UUID
		DeliveryTag, SentTag, Header, Native, ReExport, Key string
		Bytes, Imported                                     int64
		Pin                                                 model.InteractiveModelPin
	}{"delegrove:interactive-native-resume-import:v1", NativeScope{Scope{r.SessionID, r.ExecutionID, r.OwnerID, r.TeamID, r.Fence}, r.GrantGeneration}, r.CheckpointID, r.DeliveryID, r.DeliveryTag, r.SentTag, r.HeaderSHA256, r.NativeContentTag, r.ReExportSHA256, r.KeyID, r.ReExportBytes, r.ImportedMillis, pin})
}

func (k *Keyring) validResumeImport(r model.InteractiveResumeImportProof, d model.InteractiveResumeDelivery, s model.InteractiveResumeDeliverySent, pin model.InteractiveModelPin) bool {
	return k.validResumeSent(s, d, pin) && r.ExecutionID == d.ExecutionID && r.SessionID == d.SessionID && r.OwnerID == d.OwnerID && r.TeamID == d.TeamID && r.Fence == d.Fence && r.GrantGeneration == d.GrantGeneration && r.CheckpointID == d.CheckpointID && r.DeliveryID == d.DeliveryID && r.DeliveryTag == d.DeliveryTag && r.SentTag == s.SentTag && r.HeaderSHA256 == s.HeaderSHA256 && r.NativeContentTag == d.NativeContentTag && validTag(r.ReExportSHA256) && r.ReExportBytes > 0 && r.ReExportBytes <= NativeCheckpointLimit && r.ImportedMillis >= s.SentMillis && r.ImportedMillis < s.ConfirmByMillis && r.KeyID != "" && validTag(r.ImportTag) && hmac.Equal([]byte(r.ImportTag), []byte(k.resumeImportTag(r, pin)))
}

// RecordNativeResumeImportInTransaction requires the exact live grant,
// current retained checkpoint and independently verified native re-export
// in the same control transaction, plus the positive sent witness. The
// caller must perform full re-export comparison BEFORE invoking this
// insert. An ambiguous ACK remains spent and never rebinds history.
func (k *Keyring) RecordNativeResumeImportInTransaction(tx *gorm.DB, d model.InteractiveResumeDelivery, s model.InteractiveResumeDeliverySent, native StoppedSuspendEvidence, live runtimegrant.RuntimeGrantPin, pin model.InteractiveModelPin, reExportSHA string, size int64) (model.InteractiveResumeImportProof, error) {
	var zero model.InteractiveResumeImportProof
	if !validTag(reExportSHA) || size <= 0 || size > NativeCheckpointLimit || k.CheckNativeResumeDeliverySentInTransaction(tx, d, s, live, pin) != nil {
		return zero, ErrDenied
	}
	old := native.Scope.Scope
	if !native.Scope.valid() || old.ExecutionID != d.PredecessorExecutionID || old.SessionID != d.SessionID || old.OwnerID != d.OwnerID || old.TeamID != d.TeamID || native.CheckpointID != d.CheckpointID || native.NativeContentTag != d.NativeContentTag || native.Installation != live.Binding.Installation {
		return zero, ErrDenied
	}
	now, e := capacity.Now(tx)
	if e != nil || now.UnixMilli() >= s.ConfirmByMillis || now.UnixMilli() >= native.RetainUntilMillis {
		return zero, ErrDenied
	}
	var prior int64
	if tx.Model(&model.InteractiveResumeImportProof{}).Where("execution_id = ? OR delivery_id = ?", d.ExecutionID, d.DeliveryID).Count(&prior).Error != nil || prior != 0 {
		return zero, ErrConflict
	}
	r := model.InteractiveResumeImportProof{ExecutionID: d.ExecutionID, SessionID: d.SessionID, OwnerID: d.OwnerID, TeamID: d.TeamID, Fence: d.Fence, GrantGeneration: d.GrantGeneration, CheckpointID: d.CheckpointID, DeliveryID: d.DeliveryID, DeliveryTag: d.DeliveryTag, SentTag: s.SentTag, HeaderSHA256: s.HeaderSHA256, NativeContentTag: d.NativeContentTag, ReExportSHA256: reExportSHA, ReExportBytes: size, ImportedMillis: now.UnixMilli(), KeyID: k.active}
	r.ImportTag = k.resumeImportTag(r, pin)
	if !k.validResumeImport(r, d, s, pin) || tx.Create(&r).Error != nil {
		return zero, ErrConflict
	}
	return r, nil
}

// CheckNativeResumeImportProofInTransaction checks the exact stored proof
// while the short import deadline remains current. It does not open a
// new native binding or admit prompts, permissions or model requests.
func (k *Keyring) CheckNativeResumeImportProofInTransaction(tx *gorm.DB, d model.InteractiveResumeDelivery, s model.InteractiveResumeDeliverySent, r model.InteractiveResumeImportProof, live runtimegrant.RuntimeGrantPin, pin model.InteractiveModelPin) error {
	if k.CheckNativeResumeDeliverySentInTransaction(tx, d, s, live, pin) != nil || !k.validResumeImport(r, d, s, pin) {
		return ErrDenied
	}
	var stored model.InteractiveResumeImportProof
	if tx.Take(&stored, "execution_id = ?", d.ExecutionID).Error != nil || stored != r || !k.validResumeImport(stored, d, s, pin) {
		return ErrDenied
	}
	return nil
}
