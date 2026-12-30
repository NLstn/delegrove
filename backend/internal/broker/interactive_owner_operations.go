package broker

import (
	"context"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
)

// Private owner operations have one fixed trusted authorization source and
// no direct runtime endpoint. Each operation checks before the transaction,
// inside it, and again before returning any result. Lost responses to a
// mutation do not change journal idempotency or make it safe to redispatch.
func ownerLiveOperation[T any](ctx context.Context, b *Broker, keys *runtimegrant.RuntimeCapabilityKeyring, proof interactiveOwnerProof, op func(interactive.MessageOwnerGuard, [][]byte) (T, error)) (T, error) {
	var zero T
	first, err := b.authorizeInteractiveOwnerSource(ctx, keys, proof)
	if err != nil {
		return zero, interactive.ErrDenied
	}
	defer first.clear()
	result, err := op(b.interactiveOwnerCommandGuard(first.auth, keys, proof), first.canaries)
	if err != nil {
		return zero, err
	}
	current, err := b.authorizeInteractiveOwnerSource(ctx, keys, proof)
	defer current.clear()
	if err != nil || current.auth != first.auth {
		return zero, interactive.ErrDenied
	}
	return result, nil
}

func (b *Broker) ownerPendingPermissions(ctx context.Context, j *interactive.Journal, keys *runtimegrant.RuntimeCapabilityKeyring, proof interactiveOwnerProof) ([]interactive.PermissionView, error) {
	if j == nil {
		return nil, interactive.ErrDenied
	}
	return ownerLiveOperation(ctx, b, keys, proof, func(g interactive.MessageOwnerGuard, c [][]byte) ([]interactive.PermissionView, error) {
		return j.ListPendingReadPermissions(ctx, g, c)
	})
}
func (b *Broker) ownerReadPermission(ctx context.Context, j *interactive.Journal, keys *runtimegrant.RuntimeCapabilityKeyring, proof interactiveOwnerProof, id uuid.UUID) (interactive.PermissionView, error) {
	if j == nil || id == uuid.Nil {
		return interactive.PermissionView{}, interactive.ErrDenied
	}
	return ownerLiveOperation(ctx, b, keys, proof, func(g interactive.MessageOwnerGuard, c [][]byte) (interactive.PermissionView, error) {
		return j.GetReadPermission(ctx, g, id, c)
	})
}
func (b *Broker) ownerDecidePermission(ctx context.Context, j *interactive.Journal, keys *runtimegrant.RuntimeCapabilityKeyring, proof interactiveOwnerProof, permission, id uuid.UUID, decision string) (interactive.MessageStatus, error) {
	if j == nil || permission == uuid.Nil || id == uuid.Nil || (decision != "once" && decision != "reject") {
		return interactive.MessageStatus{}, interactive.ErrDenied
	}
	return ownerLiveOperation(ctx, b, keys, proof, func(g interactive.MessageOwnerGuard, c [][]byte) (interactive.MessageStatus, error) {
		return j.AdmitPermissionDecision(ctx, g, permission, id, decision, c)
	})
}
func (b *Broker) ownerReadFinish(ctx context.Context, j *interactive.Journal, keys *runtimegrant.RuntimeCapabilityKeyring, proof interactiveOwnerProof) (*interactive.FinishStatus, error) {
	if j == nil {
		return nil, interactive.ErrDenied
	}
	return ownerLiveOperation(ctx, b, keys, proof, func(g interactive.MessageOwnerGuard, _ [][]byte) (*interactive.FinishStatus, error) {
		return j.ReadFinishStatus(ctx, g)
	})
}
func (b *Broker) ownerRequestFinish(ctx context.Context, j *interactive.Journal, keys *runtimegrant.RuntimeCapabilityKeyring, proof interactiveOwnerProof, ready, id uuid.UUID) (interactive.FinishStatus, error) {
	if j == nil || ready == uuid.Nil || id == uuid.Nil {
		return interactive.FinishStatus{}, interactive.ErrDenied
	}
	return ownerLiveOperation(ctx, b, keys, proof, func(g interactive.MessageOwnerGuard, _ [][]byte) (interactive.FinishStatus, error) {
		return j.RequestFinish(ctx, g, ready, id)
	})
}

// Status is read-only and available after cleanup, but the ID must belong
// to this exact execution/fence. A session-scoped cursor cannot authorize
// a different execution even if the same person owns both.
func (b *Broker) ownerMessageStatus(ctx context.Context, j *interactive.Journal, proof interactiveOwnerProof, id uuid.UUID) (interactive.MessageStatus, error) {
	var zero interactive.MessageStatus
	if j == nil || id == uuid.Nil {
		return zero, interactive.ErrDenied
	}
	first, err := b.authorizeInteractiveOwnerReplay(ctx, proof)
	if err != nil {
		return zero, interactive.ErrDenied
	}
	defer first.clear()
	guard := b.interactiveOwnerReplayGuard(first.auth, proof)
	scope := proof.scope
	status, err := j.GetMessageStatus(ctx, interactive.Scope(scope), id, func(tx *gorm.DB, o model.Scope, sid uuid.UUID) error {
		if guard(tx, o, sid) != nil {
			return ErrDenied
		}
		var count int64
		if tx.Model(&model.InteractiveCommand{}).Where("session_id = ? AND id = ? AND execution_id = ? AND owner_id = ? AND team_id = ? AND fence = ?", sid, id, scope.ExecutionID, scope.OwnerID, scope.TeamID, scope.Fence).Count(&count).Error != nil || count != 1 {
			return ErrDenied
		}
		return nil
	})
	if err != nil {
		return zero, err
	}
	current, err := b.authorizeInteractiveOwnerReplay(ctx, proof)
	defer current.clear()
	if err != nil || current.auth != first.auth {
		return zero, interactive.ErrDenied
	}
	return status, nil
}

// This trusted owner-side operation is deliberately not exposed by the
// installed management API until positive stop/reclaim/settlement exists.
func (b *Broker) ownerReserveSuspend(ctx context.Context, j *interactive.Journal, keys *runtimegrant.RuntimeCapabilityKeyring, proof interactiveOwnerProof, ready, id uuid.UUID) (interactive.SuspendReservation, error) {
	if j == nil || ready == uuid.Nil || id == uuid.Nil {
		return interactive.SuspendReservation{}, interactive.ErrDenied
	}
	return ownerLiveOperation(ctx, b, keys, proof, func(g interactive.MessageOwnerGuard, _ [][]byte) (interactive.SuspendReservation, error) {
		return j.ReserveSuspend(ctx, g, ready, id)
	})
}
