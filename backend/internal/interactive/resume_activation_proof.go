package interactive

import (
	"crypto/hmac"
	"math"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
)

func (k *Keyring) resumeActivationTag(r model.InteractiveResumeActivationProof, live runtimegrant.RuntimeGrantPin, pin model.InteractiveModelPin) string {
	if k == nil || !live.Valid() || !pin.Valid() {
		return ""
	}
	keys, ok := k.keys[r.KeyID]
	if !ok {
		return ""
	}
	return keyedTag(keys.nativeContent, struct {
		Format                                                        string
		Scope                                                         NativeScope
		Predecessor, Checkpoint, Delivery                             uuid.UUID
		IntentTag, ImportTag, InitialNativeTag, KeyID                 string
		Ordinal, OriginSequence, OriginCommandSequence                int64
		NativeCreatedMillis, NativeRetainUntilMillis, ActivatedMillis int64
		Grant                                                         runtimegrant.RuntimeGrantPin
		Model                                                         model.InteractiveModelPin
	}{"delegrove:interactive-native-resume-activation:v1", NativeScope{Scope{r.SessionID, r.ExecutionID, r.OwnerID, r.TeamID, r.Fence}, r.GrantGeneration}, r.PredecessorExecutionID, r.CheckpointID, r.DeliveryID, r.IntentTag, r.ImportTag, r.InitialNativeTag, r.KeyID, r.Ordinal, r.OriginSequence, r.OriginCommandSequence, r.NativeCreatedMillis, r.NativeRetainUntilMillis, r.ActivatedMillis, live, pin})
}

// validResumeActivation proves a timely immutable activation against the
// original signed intent / delivery / sender / import chain and the exact
// original live grant pin. It intentionally does not use a present time or
// turn a short ACK deadline into an extended transfer right.
func (k *Keyring) validResumeActivation(r model.InteractiveResumeActivationProof, d model.InteractiveResumeDelivery, s model.InteractiveResumeDeliverySent, p model.InteractiveResumeImportProof, intent model.InteractiveResumeIntent, live runtimegrant.RuntimeGrantPin, pin model.InteractiveModelPin) bool {
	if !live.Valid() || !k.validResumeImport(p, d, s, pin) || !k.verifyResume(intent, pin) {
		return false
	}
	b := live.Binding
	return d.ExecutionID == b.Scope.ExecutionID && d.SessionID == b.Scope.SessionID && d.OwnerID == b.Scope.OwnerID && d.TeamID == b.Scope.TeamID && d.Fence == b.Scope.Fence && d.GrantGeneration == live.Generation && d.InputDigest == b.InputDigest &&
		intent.PredecessorExecutionID == d.PredecessorExecutionID && intent.SuccessorExecutionID == d.ExecutionID && intent.SessionID == d.SessionID && intent.OwnerID == d.OwnerID && intent.TeamID == d.TeamID && intent.CheckpointID == d.CheckpointID && intent.IntentTag == d.IntentTag && intent.NativeContentTag == d.NativeContentTag && intent.AccessEpoch == b.AccessEpoch && intent.Installation == b.Installation && intent.GrantGeneration != live.Generation && d.ReservedMillis >= max(intent.CreatedMillis, live.IssuedMillis) && d.ExpiresMillis <= min(intent.ExpiresMillis, live.ExpiresMillis) && s.ConfirmByMillis <= min(intent.ExpiresMillis, live.ExpiresMillis) &&
		r.ExecutionID == d.ExecutionID && r.SessionID == d.SessionID && r.OwnerID == d.OwnerID && r.TeamID == d.TeamID && r.Fence == d.Fence && r.GrantGeneration == d.GrantGeneration && r.PredecessorExecutionID == d.PredecessorExecutionID && r.CheckpointID == d.CheckpointID && r.DeliveryID == d.DeliveryID && r.IntentTag == d.IntentTag && r.ImportTag == p.ImportTag &&
		intent.SegmentOrdinal == 1 && r.Ordinal == 2 && r.OriginSequence == intent.EventSequence && r.OriginSequence >= 0 && r.OriginSequence < math.MaxInt64 && r.OriginCommandSequence == intent.CommandSequence && r.OriginCommandSequence > 0 && r.OriginCommandSequence < math.MaxInt64 &&
		validTag(r.InitialNativeTag) && r.NativeCreatedMillis >= p.ImportedMillis && r.NativeCreatedMillis >= live.IssuedMillis && r.NativeRetainUntilMillis > r.NativeCreatedMillis && r.NativeRetainUntilMillis-r.NativeCreatedMillis == maxRetention &&
		r.ActivatedMillis >= r.NativeCreatedMillis && r.ActivatedMillis >= intent.CreatedMillis && r.ActivatedMillis < min(s.ConfirmByMillis, intent.ExpiresMillis, live.ExpiresMillis, r.NativeRetainUntilMillis) && r.KeyID != "" && validTag(r.ActivationTag) && hmac.Equal([]byte(r.ActivationTag), []byte(k.resumeActivationTag(r, live, pin)))
}

// RecordNativeResumeActivationInTransaction inserts the exact initialized
// history witness only while the original short ACK deadline remains live.
// The trusted broker must first independently qualify current source,
// stopped/reclaimed predecessor and mTLS/bearer live successor in this
// same locked transaction. No command, model API, or replay is admitted.
func (k *Keyring) RecordNativeResumeActivationInTransaction(tx *gorm.DB, native StoppedSuspendEvidence, d model.InteractiveResumeDelivery, s model.InteractiveResumeDeliverySent, p model.InteractiveResumeImportProof, live runtimegrant.RuntimeGrantPin, pin model.InteractiveModelPin) (model.InteractiveResumeActivationProof, error) {
	var zero model.InteractiveResumeActivationProof
	init, e := k.InspectNativeResumeInitializationInTransaction(tx, d, s, p, live, pin)
	if e != nil {
		return zero, ErrDenied
	}
	intent, old, e := k.resumeInitializationIntent(tx, d, s, p, live, pin)
	if e != nil || native.Scope != old || native.CheckpointID != intent.CheckpointID || native.NativeContentTag != intent.NativeContentTag || native.ReservationTag != intent.ReservationTag || native.Installation != intent.Installation || native.RetainUntilMillis < intent.ExpiresMillis {
		return zero, ErrDenied
	}
	bound, e := nativeLookup(tx, NativeScope{Scope(live.Binding.Scope), live.Generation})
	if e != nil || bound.CreationID != d.DeliveryID || bound.Revision != 2 || !validTag(bound.PayloadTag) {
		return zero, ErrDenied
	}
	now, e := capacity.Now(tx)
	if e != nil || !live.Live(now) || now.UnixMilli() >= min(s.ConfirmByMillis, native.RetainUntilMillis) {
		return zero, ErrDenied
	}
	var count int64
	if tx.Model(&model.InteractiveResumeActivationProof{}).Where("execution_id = ? OR delivery_id = ? OR predecessor_execution_id = ?", d.ExecutionID, d.DeliveryID, d.PredecessorExecutionID).Count(&count).Error != nil || count != 0 {
		return zero, ErrConflict
	}
	r := model.InteractiveResumeActivationProof{ExecutionID: d.ExecutionID, SessionID: d.SessionID, OwnerID: d.OwnerID, TeamID: d.TeamID, Fence: d.Fence, GrantGeneration: d.GrantGeneration, PredecessorExecutionID: d.PredecessorExecutionID, CheckpointID: d.CheckpointID, DeliveryID: d.DeliveryID, IntentTag: d.IntentTag, ImportTag: p.ImportTag, Ordinal: init.Ordinal, OriginSequence: init.OriginSequence, OriginCommandSequence: init.OriginCommandSequence, InitialNativeTag: bound.PayloadTag, NativeCreatedMillis: bound.CreatedMillis, NativeRetainUntilMillis: bound.RetainUntilMillis, ActivatedMillis: now.UnixMilli(), KeyID: k.active}
	r.ActivationTag = k.resumeActivationTag(r, live, pin)
	if !k.validResumeActivation(r, d, s, p, intent, live, pin) || tx.Create(&r).Error != nil {
		return zero, ErrConflict
	}
	return r, nil
}

// CheckNativeResumeActivationProofInTransaction validates historical
// evidence of timely initialization. It does NOT perform source or cursor
// authorization and does not provide any new transfer, ACK, native bind,
// command or inference right. An ongoing guard must independently qualify
// the current source, exact live grant and activity-aware lineage before
// using this merely as one prerequisite.
type resumeActivationEvidence uint8

const (
	resumeEvidenceLive resumeActivationEvidence = iota
	resumeEvidenceStopped
	resumeEvidenceFinalized
)

func (k *Keyring) CheckNativeResumeActivationProofInTransaction(tx *gorm.DB, live runtimegrant.RuntimeGrantPin, pin model.InteractiveModelPin) (model.InteractiveResumeActivationProof, error) {
	return k.checkResumeActivationProof(tx, live, pin, resumeEvidenceLive)
}

// CheckStoppedResumeActivationProofInTransaction is historical evidence
// for the separately authenticated collector. It never gives a stopped
// workload permission to read, execute, spend or import. The accepting
// Finish proof and exact positive provider stop must precede collection.
func (k *Keyring) CheckStoppedResumeActivationProofInTransaction(tx *gorm.DB, stopped runtimegrant.RuntimeGrantPin, pin model.InteractiveModelPin) (model.InteractiveResumeActivationProof, error) {
	return k.checkResumeActivationProof(tx, stopped, pin, resumeEvidenceStopped)
}

// CheckFinalizedResumeActivationProofInTransaction supplies retained
// replay metadata only after the positive terminal result and cleanup.
// It can never extend a grant or authorize a runtime operation.
func (k *Keyring) CheckFinalizedResumeActivationProofInTransaction(tx *gorm.DB, stopped runtimegrant.RuntimeGrantPin, pin model.InteractiveModelPin) (model.InteractiveResumeActivationProof, error) {
	return k.checkResumeActivationProof(tx, stopped, pin, resumeEvidenceFinalized)
}

func (k *Keyring) checkResumeActivationProof(tx *gorm.DB, live runtimegrant.RuntimeGrantPin, pin model.InteractiveModelPin, mode resumeActivationEvidence) (model.InteractiveResumeActivationProof, error) {
	var r model.InteractiveResumeActivationProof
	deny := func() (model.InteractiveResumeActivationProof, error) {
		return model.InteractiveResumeActivationProof{}, ErrDenied
	}
	if tx == nil || k == nil || !live.Valid() || !pin.Valid() {
		return deny()
	}
	scope := Scope(live.Binding.Scope)
	now, e := capacity.Now(tx)
	if e != nil {
		return deny()
	}
	switch mode {
	case resumeEvidenceLive:
		if !live.Live(now) || checkLiveScope(tx, scope, now) != nil {
			return deny()
		}
	case resumeEvidenceStopped, resumeEvidenceFinalized:
		if k.checkStoppedResumeFinish(tx, live, now, mode == resumeEvidenceFinalized) != nil {
			return deny()
		}
	default:
		return deny()
	}
	b := live.Binding
	epoch, e := (model.Scope{Owner: scope.OwnerID, Team: scope.TeamID}).AccessEpoch(tx)
	if e != nil || epoch != b.AccessEpoch {
		return deny()
	}
	var lease model.WorkerLease
	var grant model.InteractiveRuntimeGrant
	if tx.Take(&lease, "execution_id = ?", scope.ExecutionID).Error != nil || (mode != resumeEvidenceFinalized && lease.HolderID != b.HolderID) || lease.Binding != b.Installation ||
		tx.Take(&grant, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ?", scope.ExecutionID, scope.SessionID, scope.OwnerID, scope.TeamID, scope.Fence).Error != nil ||
		grant.Generation != live.Generation || grant.KeyID != live.KeyID || grant.IssuedMillis != live.IssuedMillis || grant.ExpiresMillis != live.ExpiresMillis || grant.HolderID != b.HolderID || grant.PodID != b.PodID || grant.Installation != b.Installation || grant.InputDigest != b.InputDigest || grant.PhasePlanDigest != b.PhasePlanDigest || grant.CertificateDigest != b.CertificateDigest || grant.AccessEpoch != b.AccessEpoch || grant.Mode != b.Mode || grant.ModelPin() != pin {
		return deny()
	}
	var d model.InteractiveResumeDelivery
	var s model.InteractiveResumeDeliverySent
	var p model.InteractiveResumeImportProof
	var intent model.InteractiveResumeIntent
	if tx.Take(&r, "execution_id = ?", scope.ExecutionID).Error != nil ||
		tx.Take(&d, "execution_id = ?", scope.ExecutionID).Error != nil ||
		tx.Take(&s, "execution_id = ?", scope.ExecutionID).Error != nil ||
		tx.Take(&p, "execution_id = ?", scope.ExecutionID).Error != nil ||
		tx.Take(&intent, "successor_execution_id = ?", scope.ExecutionID).Error != nil ||
		!k.validResumeActivation(r, d, s, p, intent, live, pin) ||
		now.UnixMilli() < r.ActivatedMillis || now.UnixMilli() >= min(intent.ExpiresMillis, r.NativeRetainUntilMillis) {
		return deny()
	}
	// A later native revision may move the anchor and event watermark,
	// but the original identity, creation and retention cannot change.
	bound, e := nativeLookup(tx, NativeScope{scope, live.Generation})
	if e != nil || bound.State != "bound" || bound.CreationID != r.DeliveryID || bound.CreatedMillis != r.NativeCreatedMillis || bound.RetainUntilMillis != r.NativeRetainUntilMillis || bound.Revision < 2 || bound.LastEventSequence < r.OriginSequence || (bound.Revision == 2 && bound.PayloadTag != r.InitialNativeTag) {
		return deny()
	}
	if payload, err := k.openNative(bound, NativeScope{scope, live.Generation}); err != nil || payload.Anchor == "" {
		return deny()
	}
	return r, nil
}
