package workspace

import (
	"context"

	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
)

// CheckAllocationCreate is the original live holder's one-shot provider
// create authorization, after its durable intent but before the API call.
func (j *Journal) CheckAllocationCreate(ctx context.Context, r Ref, p kube.WorkspacePlan) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		if l.plan != p || l.row.ClaimCreateRequestedAt == nil || l.row.ClaimObservedAt != nil || l.row.BoundAt != nil || l.lease.Phase != Starting {
			return ErrUncertain
		}
		return l.authorize()
	})
}

// CheckAllocationRead allows recovery of either the original or a later
// fenced cleanup holder's SAME prior create, never another allocation.
func (j *Journal) CheckAllocationRead(ctx context.Context, r Ref, p kube.WorkspacePlan) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		if l.plan != p || l.row.ClaimCreateRequestedAt == nil || l.row.ReclaimRequestedAt != nil {
			return ErrUncertain
		}
		return nil
	})
}
