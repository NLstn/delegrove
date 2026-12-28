package leaseworker

import (
	"context"

	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
)

type workspaceResultController interface {
	ObserveWorkspaceResult(context.Context, workspace.Ref) error
	FinishWorkspace(context.Context, workspace.Ref) error
}

// Complete only after each provider phase has stopped and been positively
// removed. The trusted result service verifies the encrypted candidate and
// commits the final status; the restricted worker never queries its table.
// A recovering holder resumes exact cleanup and cannot mint another result.
func (s *Store) completeWorkspace(ctx context.Context, c *Claim, g *Guard, result workspaceResultController, reclaimer kube.WorkspaceReclaimAPI) (bool, error) {
	if result == nil {
		return false, workspace.ErrUncertain
	}
	if done, e := s.workspaceFinished(ctx, c, g); e != nil || done {
		return done, e
	}
	w, rows, _, e := s.workspaceRecord(ctx, c, g)
	if e != nil {
		return false, e
	}
	ref := workspaceRef(c)
	if e = s.observeWorkspaceCandidate(ctx, c, g, result, w, rows); e != nil {
		return false, e
	}
	if w.ClaimCreateRequestedAt != nil {
		if w.BoundAt == nil {
			return false, workspace.ErrUncertain
		}
		done, e := s.reclaimWorkspace(ctx, c, g, reclaimer)
		if e != nil || !done {
			return false, e
		}
	}
	if e = s.workspaceGuard(ctx, c, g); e != nil {
		return false, e
	}
	e = result.FinishWorkspace(ctx, ref)
	// Even a positive acknowledgement is not itself a terminal receipt.
	// A lost response is also reconciled from these exact durable rows.
	done, check := s.workspaceFinished(ctx, c, g)
	if check == nil && done {
		return true, nil
	}
	if e != nil {
		return false, e
	}
	if check != nil {
		return false, check
	}
	return false, workspace.ErrUncertain
}

// workspaceFinished only reconciles the original guarded holder's exact
// terminal transaction. No artifact data need be visible to the worker.
func (s *Store) workspaceFinished(ctx context.Context, c *Claim, g *Guard) (bool, error) {
	if e := s.workspaceGuard(ctx, c, g); e != nil {
		return false, e
	}
	var l model.WorkerLease
	if e := s.db.WithContext(ctx).Take(&l, "execution_id = ? AND session_id = ?", c.Execution.ID, c.Session.ID).Error; e != nil {
		return false, e
	}
	if l.HolderID != c.Lease.HolderID || l.Fence != c.Lease.Fence || l.Binding != c.Lease.Binding || l.Adapter != model.WorkspaceAdapter || l.OwnerID == nil || l.TeamID == nil || c.Lease.OwnerID == nil || c.Lease.TeamID == nil || *l.OwnerID != *c.Lease.OwnerID || *l.TeamID != *c.Lease.TeamID {
		return false, ErrStale
	}
	if l.Phase != Terminal {
		return false, nil
	}
	if l.Result != model.Succeeded && l.Result != model.Failed && l.Result != model.Cancelled {
		return false, workspace.ErrUncertain
	}
	var session model.Session
	var execution model.Execution
	if e := s.db.WithContext(ctx).Select("id", "status", "execution_adapter", "execution_binding").Take(&session, "id = ?", l.SessionID).Error; e != nil {
		return false, e
	}
	if e := s.db.WithContext(ctx).Select("id", "session_id", "status", "finished_at").Take(&execution, "id = ? AND session_id = ?", l.ExecutionID, l.SessionID).Error; e != nil {
		return false, e
	}
	if session.Status != l.Result || session.ExecutionAdapter != l.Adapter || session.ExecutionBinding != l.Binding || execution.Status != l.Result || execution.FinishedAt == nil {
		return false, workspace.ErrUncertain
	}
	return true, nil
}

// observeWorkspaceCandidate verifies positive lifecycle state before the
// trusted result controller observes its encrypted candidate. It never
// finalizes the result or releases capacity.
func (s *Store) observeWorkspaceCandidate(ctx context.Context, c *Claim, g *Guard, result workspaceResultController, w model.ExecutionWorkspace, rows []model.WorkspacePhase) error {
	if result == nil {
		return workspace.ErrUncertain
	}
	ref := workspaceRef(c)
	var e error
	if w.AbortedAt == nil && w.ArtifactID == nil {
		if len(rows) != 3 || w.CollectorDigest == "" {
			return workspace.ErrUncertain
		}
		for _, p := range rows {
			if p.AbsentAt == nil || p.TerminalObservedAt == nil || !p.TerminalSuccess {
				return workspace.ErrUncertain
			}
		}

		if e = s.workspaceGuard(ctx, c, g); e != nil {
			return e
		}
		if e = result.ObserveWorkspaceResult(ctx, ref); e != nil {
			return e
		}
	}
	return nil
}
