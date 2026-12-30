package broker

import (
	"context"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
)

// The workload side has no owner-admission or owner-status method.
// Neither an authenticated native leaf nor an activated resume proof
// can submit an owner message by selecting a different guard.
type activatedResumeRuntimeMessages interface {
	ClaimMessage(context.Context, interactive.LiveGuard) (*interactive.MessageDelivery, error)
	ClaimedMessage(context.Context, interactive.LiveGuard) (*interactive.ClaimedMessageRef, error)
	ObserveMessageAdmission(context.Context, interactive.LiveGuard, uuid.UUID, string, string) (interactive.MessageStatus, error)
	CheckMessageClaim(context.Context, interactive.LiveGuard, uuid.UUID) error
	AppendCompleted(context.Context, interactive.LiveGuard, string, []string, [][]byte) (interactive.AppendResult, error)
}

// withActivatedResumeRuntimeMessages is a private one-operation
// integration point. It independently authenticates the current live
// mTLS/bearer and source before the operation, rechecks exact local
// source/activation/lineage under the journal transaction, and freshly
// qualifies source again before returning. A failed or ambiguous result
// must not be re-dispatched. No listener invokes this helper yet.
func (b *Broker) withActivatedResumeRuntimeMessages(ctx context.Context, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer string, perform func(activatedResumeRuntimeMessages, interactive.LiveGuard, [][]byte) error) error {
	if perform == nil {
		return ErrDenied
	}
	return b.withActivatedResumeRuntimeJournal(ctx, keys, proof, bearer, func(j *interactive.ActivatedResumeMessageJournal, pin runtimegrant.RuntimeGrantPin, canaries [][]byte) error {
		scope := interactive.Scope(pin.Binding.Scope)
		return perform(j, func(*gorm.DB) (interactive.Scope, error) { return scope, nil }, canaries)
	})
}

type activatedResumeRuntimeNative interface {
	activatedResumeRuntimeMessages
	RegisterReadPermission(context.Context, interactive.LiveGuard, interactive.ReadPermission, [][]byte) (interactive.PermissionView, error)
	ClaimCommand(context.Context, interactive.LiveGuard, [][]byte) (*interactive.CommandDelivery, error)
	CheckPermissionClaim(context.Context, interactive.LiveGuard, uuid.UUID) error
	ObservePermissionAdmission(context.Context, interactive.LiveGuard, uuid.UUID, uuid.UUID, interactive.ReadPermission, string) (interactive.MessageStatus, error)
	NativeSession(context.Context, interactive.NativeGuard) (*interactive.NativeSessionView, error)
	ConfirmActivatedOriginIdle(context.Context, interactive.NativeGuard, string, interactive.NativeOriginIdleWitness) (interactive.NativeSessionView, error)
	BoundNativeGuard(interactive.NativeGuard, string) interactive.LiveGuard
	AdvanceBoundNativeAnchor(context.Context, interactive.NativeGuard, string, interactive.NativeAdvance) (interactive.NativeSessionView, error)
	ProbeFinish(context.Context, interactive.NativeGuard, string) (*interactive.FinishProbe, error)
	ObserveIdle(context.Context, interactive.NativeGuard, string, interactive.FinishChallenge) (interactive.FinishStatus, error)
	AcceptFinish(context.Context, interactive.NativeGuard, string, interactive.FinishChallenge, uuid.UUID, uuid.UUID) (interactive.FinishStatus, error)
}

// Only the exact activated workload may read its already imported
// binding and settle native receipts. It can never create/rebind a
// native session or use management owner operations.
func (b *Broker) withActivatedResumeRuntimeNative(ctx context.Context, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer string, perform func(activatedResumeRuntimeNative, interactive.NativeGuard, [][]byte) error) error {
	if perform == nil {
		return ErrDenied
	}
	return b.withActivatedResumeRuntimeJournal(ctx, keys, proof, bearer, func(j *interactive.ActivatedResumeMessageJournal, pin runtimegrant.RuntimeGrantPin, canaries [][]byte) error {
		ns := interactive.NativeScope{Scope: interactive.Scope(pin.Binding.Scope), Generation: pin.Generation}
		return perform(j, func(*gorm.DB) (interactive.NativeScope, error) { return ns, nil }, canaries)
	})
}

func (b *Broker) withActivatedResumeRuntimeJournal(ctx context.Context, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer string, perform func(*interactive.ActivatedResumeMessageJournal, runtimegrant.RuntimeGrantPin, [][]byte) error) error {
	return b.withActivatedResumeRuntimeJournalChecked(ctx, keys, proof, bearer, perform, nil)
}
func (b *Broker) withActivatedResumeRuntimeNativeChecked(ctx context.Context, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer string, perform, post func(activatedResumeRuntimeNative, interactive.NativeGuard, [][]byte) error) error {
	wrap := func(op func(activatedResumeRuntimeNative, interactive.NativeGuard, [][]byte) error) func(*interactive.ActivatedResumeMessageJournal, runtimegrant.RuntimeGrantPin, [][]byte) error {
		if op == nil {
			return nil
		}
		return func(j *interactive.ActivatedResumeMessageJournal, pin runtimegrant.RuntimeGrantPin, canaries [][]byte) error {
			ns := interactive.NativeScope{Scope: interactive.Scope(pin.Binding.Scope), Generation: pin.Generation}
			return op(j, func(*gorm.DB) (interactive.NativeScope, error) { return ns, nil }, canaries)
		}
	}
	return b.withActivatedResumeRuntimeJournalChecked(ctx, keys, proof, bearer, wrap(perform), wrap(post))
}

func (b *Broker) withActivatedResumeRuntimeJournalChecked(ctx context.Context, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer string, perform, post func(*interactive.ActivatedResumeMessageJournal, runtimegrant.RuntimeGrantPin, [][]byte) error) error {
	if perform == nil {
		return ErrDenied
	}
	var canaries [][]byte
	first, e := b.qualifyActivatedResumeRuntimeCanaries(ctx, keys, proof, bearer, &canaries)
	if e != nil {
		return e
	}
	defer clearResumeCanaries(canaries)
	journal, e := interactive.NewActivatedResumeMessageJournal(b.db, keys.native, func(tx *gorm.DB) (runtimegrant.RuntimeGrantPin, model.InteractiveModelPin, error) {
		current, err := b.resumeRuntimeModeLocked(tx, keys, proof, bearer, "", nil, nil, resumeActivated)
		if err != nil || current != first.resumeRuntimeQualification {
			return runtimegrant.RuntimeGrantPin{}, model.InteractiveModelPin{}, ErrDenied
		}
		return current.pin, current.modelPin, nil
	})
	if e != nil {
		return e
	}
	// The operation's scope is the exact independently authenticated
	// leaf/grant, never a request field. The journal's separate guard
	// repeats the complete activated local proof before any lookup.
	if e = perform(journal, first.pin, canaries); e != nil {
		return e
	}
	fresh, e := b.qualifyActivatedResumeRuntime(ctx, keys, proof, bearer)
	if e != nil || fresh != first || ctx.Err() != nil {
		return ErrDenied
	}
	if post != nil {
		if e = post(journal, fresh.pin, canaries); e != nil || ctx.Err() != nil {
			return ErrDenied
		}
	}
	return nil
}
