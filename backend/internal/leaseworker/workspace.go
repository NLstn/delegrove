package leaseworker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"k8s.io/apimachinery/pkg/types"
)

// newWorkspaceStore is private to the trusted coordinator. No public API,
// command or existing worker can select this adapter. A production caller
// must first independently attest the installation and its storage pin;
// the binding digest alone is not proof of that attestation.
func newWorkspaceStore(db *gorm.DB, holder uuid.UUID, ttl, timeout time.Duration, binding string, plan kube.WorkspacePlan) (*Store, error) {
	if !model.ValidExecutionBinding(binding) || plan.ExecutionID != uuid.Nil || plan.LaunchFence != 0 || plan.SizeMiB != 0 {
		return nil, errors.New("pinned workspace installation template required")
	}
	candidate := plan
	candidate.ExecutionID, candidate.LaunchFence, candidate.SizeMiB = uuid.New(), 1, 1
	if _, err := candidate.Digest(); err != nil {
		return nil, err
	}
	s, err := NewStore(db, holder, ttl, timeout)
	if err != nil {
		return nil, err
	}
	s.workspaceBinding, s.workspacePlan = binding, plan
	return s, nil
}

func (s *Store) claimWorkspace(ctx context.Context) (*Claim, *Guard, error) {
	return s.claimNextForAdapter(ctx, model.WorkspaceAdapter)
}

func (s *Store) claimWorkspaceMeasured(ctx context.Context, preclaim *int64) (*Claim, *Guard, error) {
	return s.claimNextForAdapterMeasured(ctx, model.WorkspaceAdapter, preclaim)
}

func workspaceRef(c *Claim) workspace.Ref {
	return workspace.Ref{ExecutionID: c.Execution.ID, SessionID: c.Session.ID, HolderID: c.Lease.HolderID, Fence: c.Lease.Fence, Binding: c.Lease.Binding}
}

// heartbeatWorkspace checks the dedicated advisory connection as well as the
// current fenced journal. The journal atomically converts policy changes,
// cancellation or timeout into cleanup-only state; no capacity is released.
func (s *Store) heartbeatWorkspace(ctx context.Context, c *Claim, g *Guard) (bool, error) {
	binding, err := s.bindingFor(model.WorkspaceAdapter)
	if err != nil || c == nil || g == nil || g.conn == nil || g.executionID != c.Execution.ID ||
		c.Lease.HolderID != s.holder || c.Lease.Binding != binding || c.Lease.Adapter != model.WorkspaceAdapter {
		return false, ErrStale
	}
	if err = g.alive(ctx); err != nil {
		return false, err
	}
	return workspace.New(s.db).Heartbeat(ctx, workspaceRef(c), s.ttl)
}

// recoverWorkspace fences an expired holder only after acquiring its original
// execution advisory lock. Recovery is cleanup-only and never creates a new
// allocation or phase. A missing or inconsistent journal holds the lease.
func (s *Store) recoverWorkspace(ctx context.Context) (*Claim, *Guard, error) {
	binding, err := s.bindingFor(model.WorkspaceAdapter)
	if err != nil {
		return nil, nil, err
	}
	var rows []candidate
	err = s.db.WithContext(ctx).Table("worker_leases").Select("session_id,execution_id").
		Where("adapter = ? AND binding = ? AND phase <> ? AND expires_at <= clock_timestamp()", model.WorkspaceAdapter, binding, Terminal).
		Order("expires_at,execution_id").Limit(64).Scan(&rows).Error
	if err != nil {
		return nil, nil, err
	}
	for _, v := range rows {
		guard, e := s.tryGuard(ctx, v.ExecutionID)
		if errors.Is(e, ErrIdle) {
			continue
		}
		if e != nil {
			return nil, nil, e
		}
		var recovered *Claim
		e = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if e := model.LockAccessPolicy(tx.Session(&gorm.Session{NewDB: true})); e != nil {
				return e
			}
			var session model.Session
			if e := sessionMetadata(tx).Clauses(clause.Locking{Strength: "UPDATE"}).Take(&session, "id = ?", v.SessionID).Error; e != nil {
				return e
			}
			var l model.WorkerLease
			if e := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&l, "execution_id = ? AND session_id = ?", v.ExecutionID, v.SessionID).Error; e != nil {
				return e
			}
			now, e := dbNow(tx)
			if e != nil {
				return e
			}
			if l.Adapter != model.WorkspaceAdapter || l.Binding != binding || l.Phase == Terminal || now.Before(l.ExpiresAt) ||
				session.RunnerMode != "shared" || session.ExecutionAdapter != model.WorkspaceAdapter || session.ExecutionBinding != binding ||
				(session.Status != model.Running && session.Status != model.CancelRequested) {
				return ErrIdle
			}
			if l.Fence <= 0 || l.Fence == int64(^uint64(0)>>1) {
				return fmt.Errorf("workspace fence exhausted")
			}
			// The journal validates the full allocation, scope, reservation,
			// phase sequence and immutable original holder after the fence
			// update, still inside this transaction. Failure rolls back.
			l.Fence++
			l.HolderID = s.holder
			l.ExpiresAt = now.Add(s.ttl)
			if e = tx.Model(&l).Updates(map[string]any{"fence": l.Fence, "holder_id": l.HolderID, "expires_at": l.ExpiresAt}).Error; e != nil {
				return e
			}
			c := &Claim{Session: session, Execution: model.Execution{ID: v.ExecutionID, SessionID: v.SessionID}, Lease: l}
			j := workspace.New(tx.Session(&gorm.Session{NewDB: true}))
			if e = j.Recover(ctx, workspaceRef(c)); e != nil {
				return e
			}
			if e = tx.Take(&l, "execution_id = ?", v.ExecutionID).Error; e != nil {
				return e
			}
			c.Lease = l
			recovered = c
			return nil
		})
		if e == nil {
			return recovered, guard, nil
		}
		guard.Close()
		if errors.Is(e, ErrIdle) {
			continue
		}
		return nil, nil, e
	}
	return nil, nil, ErrIdle
}

// reclaimWorkspace uses the actual provider capability only after the
// journal proves all phase Pods are positively stopped and absent. The
// current advisory guard is checked before every operation. This method is
// not exposed through a production command yet.
func (s *Store) reclaimWorkspace(ctx context.Context, c *Claim, g *Guard, provider kube.WorkspaceReclaimAPI) (bool, error) {
	binding, e := s.bindingFor(model.WorkspaceAdapter)
	if e != nil || c == nil || g == nil || g.conn == nil || g.executionID != c.Execution.ID ||
		c.Lease.HolderID != s.holder || c.Lease.Binding != binding || c.Lease.Adapter != model.WorkspaceAdapter {
		return false, ErrStale
	}
	if e = g.alive(ctx); e != nil {
		return false, e
	}
	j := workspace.New(s.db)
	r := workspaceRef(c)
	w, _, e := j.Inspect(ctx, r)
	if e != nil {
		return false, e
	}
	var p kube.WorkspacePlan
	if e = json.Unmarshal([]byte(w.PlanJSON), &p); e != nil {
		return false, e
	}
	b := kube.BoundWorkspace{Claim: kube.ClaimReceipt{Name: w.ClaimName, UID: types.UID(w.ClaimUID), PlanDigest: w.PlanDigest}, PVName: w.PVName, PVUID: types.UID(w.PVUID), VolumeDigest: w.VolumeDigest}
	if !p.MatchesBound(b) {
		return false, workspace.ErrUncertain
	}
	proof := kube.ReclaimProof{Bound: b, Digest: w.ReclaimProofDigest}
	if w.ReclaimRequestedAt == nil {
		proof, e = provider.Prepare(ctx, p, b, func(ctx context.Context) error {
			if e := g.alive(ctx); e != nil {
				return e
			}
			return j.CanReclaim(ctx, r, b)
		})
		if e != nil {
			return false, e
		}
		if e = j.RequestReclaim(ctx, r, proof); e != nil {
			return false, e
		}
	}
	check := func(ctx context.Context) error {
		if e := g.alive(ctx); e != nil {
			return e
		}
		return j.CheckReclaim(ctx, r, proof)
	}
	if w.ReclaimedAt != nil {
		return true, check(ctx)
	}
	complete, e := provider.Reconcile(ctx, p, proof, check)
	if e != nil || !complete {
		return false, e
	}
	if e = check(ctx); e != nil {
		return false, e
	}
	if e = j.ObserveReclaimed(ctx, r, proof); e != nil {
		return false, e
	}
	return true, nil
}
