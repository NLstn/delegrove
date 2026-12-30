package broker

import (
	"context"

	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// recordInitializedResumeActivation is a private control operation, not
// installed on any listener. Fresh upstream and current exact initialized
// source/grant proof precede the immutable insert; they are repeated
// before reporting success. An ambiguous result is not retried. The
// record alone grants no runtime, model, journal or transfer authority.
func (b *Broker) recordInitializedResumeActivation(ctx context.Context, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer string) (model.InteractiveResumeActivationProof, error) {
	var zero model.InteractiveResumeActivationProof
	qualified, e := b.qualifyInitializedResumeRuntime(ctx, keys, proof, bearer)
	if e != nil {
		return zero, e
	}
	var recorded model.InteractiveResumeActivationProof
	e = b.trustedTx(ctx, func(tx *gorm.DB) error {
		var err error
		recorded, err = b.recordInitializedResumeActivationLocked(tx, keys, proof, bearer, qualified)
		return err
	})
	if e != nil {
		return zero, e
	}
	fresh, e := b.qualifyInitializedResumeRuntime(ctx, keys, proof, bearer)
	if e != nil || fresh != qualified {
		return zero, ErrDenied
	}
	e = b.trustedTx(ctx, func(tx *gorm.DB) error {
		current, err := b.resumeRuntimeModeLocked(tx, keys, proof, bearer, "", nil, nil, resumeInitialized)
		if err != nil || current != qualified.resumeRuntimeQualification {
			return ErrDenied
		}
		stored, err := keys.native.CheckNativeResumeActivationProofInTransaction(tx, current.pin, current.modelPin)
		if err != nil || stored != recorded {
			return ErrDenied
		}
		return nil
	})
	if e != nil || ctx.Err() != nil {
		return zero, ErrDenied
	}
	return recorded, nil
}

func (b *Broker) recordInitializedResumeActivationLocked(tx *gorm.DB, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer string, qualified initializedResumeQualification) (model.InteractiveResumeActivationProof, error) {
	var zero model.InteractiveResumeActivationProof
	current, e := b.resumeRuntimeModeLocked(tx, keys, proof, bearer, "", nil, nil, resumeInitialized)
	if e != nil || current != qualified.resumeRuntimeQualification {
		return zero, ErrDenied
	}
	execution := current.pin.Binding.Scope.ExecutionID
	var d model.InteractiveResumeDelivery
	var s model.InteractiveResumeDeliverySent
	var p model.InteractiveResumeImportProof
	if tx.Take(&d, "execution_id = ?", execution).Error != nil || tx.Take(&s, "execution_id = ?", execution).Error != nil || tx.Take(&p, "execution_id = ?", execution).Error != nil {
		return zero, ErrDenied
	}
	return keys.native.RecordNativeResumeActivationInTransaction(tx, current.predecessor.native, d, s, p, current.pin, current.modelPin)
}
