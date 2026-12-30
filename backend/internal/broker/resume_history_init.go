package broker

import (
	"context"

	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// initializeResumeHistory is private, unmounted data preparation. Actual
// fresh upstream and current live-preimport proof are checked before the
// atomic initialization. The ordinary runtime remains closed afterwards;
// no installed listener may use this result to admit activity before a
// distinct post-initialization source and lineage guard exists.
func (b *Broker) initializeResumeHistory(ctx context.Context, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer string, receipt wire.NativeResumeAckReceipt) (interactive.ResumeHistoryInitialization, error) {
	var out interactive.ResumeHistoryInitialization
	qualified, e := b.qualifyResumeRuntime(ctx, keys, proof, bearer)
	if e != nil {
		return out, e
	}
	e = b.trustedTx(ctx, func(tx *gorm.DB) error {
		var err error
		out, err = b.initializeResumeHistoryLocked(tx, keys, proof, bearer, qualified, receipt)
		return err
	})
	if e != nil {
		return interactive.ResumeHistoryInitialization{}, e
	}
	return out, nil
}
func (b *Broker) initializeResumeHistoryLocked(tx *gorm.DB, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer string, qualified resumeRuntimeQualification, receipt wire.NativeResumeAckReceipt) (interactive.ResumeHistoryInitialization, error) {
	var zero interactive.ResumeHistoryInitialization
	current, e := b.resumeRuntimeLocked(tx, keys, proof, bearer, "")
	if e != nil || current != qualified {
		return zero, ErrDenied
	}
	execution := current.pin.Binding.Scope.ExecutionID
	var d model.InteractiveResumeDelivery
	var s model.InteractiveResumeDeliverySent
	var p model.InteractiveResumeImportProof
	if tx.Take(&d, "execution_id = ?", execution).Error != nil || tx.Take(&s, "execution_id = ?", execution).Error != nil || tx.Take(&p, "execution_id = ?", execution).Error != nil || p.DeliveryID != receipt.DeliveryID || p.ImportTag != receipt.ImportTag || p.ImportedMillis != receipt.ImportedMillis {
		return zero, ErrDenied
	}
	return keys.native.InitializeNativeResumeHistoryInTransaction(tx, current.predecessor.native, d, s, p, current.pin, current.modelPin)
}
