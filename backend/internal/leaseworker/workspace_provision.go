package leaseworker

import (
	"context"
	"encoding/json"

	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"k8s.io/apimachinery/pkg/types"
)

func (s *Store) workspaceGuard(ctx context.Context, c *Claim, g *Guard) error {
	binding, e := s.bindingFor(model.WorkspaceAdapter)
	if e != nil || c == nil || g == nil || g.conn == nil || g.executionID != c.Execution.ID || c.Lease.HolderID != s.holder ||
		c.Lease.Adapter != model.WorkspaceAdapter || c.Lease.Binding != binding {
		return ErrStale
	}
	return g.alive(ctx)
}
func (s *Store) workspaceRecord(ctx context.Context, c *Claim, g *Guard) (model.ExecutionWorkspace, []model.WorkspacePhase, kube.WorkspacePlan, error) {
	var p kube.WorkspacePlan
	if e := s.workspaceGuard(ctx, c, g); e != nil {
		return model.ExecutionWorkspace{}, nil, p, e
	}
	w, phases, e := workspace.New(s.db).Inspect(ctx, workspaceRef(c))
	if e != nil {
		return w, nil, p, e
	}
	if json.Unmarshal([]byte(w.PlanJSON), &p) != nil || p.Namespace != s.workspacePlan.Namespace || p.NamespaceUID != s.workspacePlan.NamespaceUID || p.Storage != s.workspacePlan.Storage ||
		p.ExecutionID != c.Execution.ID || p.LaunchFence != w.LaunchFence {
		return w, nil, p, workspace.ErrUncertain
	}
	return w, phases, p, nil
}
func boundRecord(w model.ExecutionWorkspace, p kube.WorkspacePlan) (kube.BoundWorkspace, error) {
	b := kube.BoundWorkspace{Claim: kube.ClaimReceipt{Name: w.ClaimName, UID: types.UID(w.ClaimUID), PlanDigest: w.PlanDigest}, PVName: w.PVName, PVUID: types.UID(w.PVUID), VolumeDigest: w.VolumeDigest}
	if w.BoundAt == nil || !p.MatchesBound(b) {
		return kube.BoundWorkspace{}, workspace.ErrUncertain
	}
	return b, nil
}

// provisionWorkspace is the actual trusted provisioner integration. It
// commits one create intent, calls the provider exactly once and then
// observes exact binding. A failed response or cleanup takeover can ONLY
// recover that same claim by read; a missing object never releases quota.
func (s *Store) provisionWorkspace(ctx context.Context, c *Claim, g *Guard, api kube.WorkspaceAPI) (kube.BoundWorkspace, error) {
	var zero kube.BoundWorkspace
	w, _, p, e := s.workspaceRecord(ctx, c, g)
	if e != nil {
		return zero, e
	}
	j := workspace.New(s.db)
	r := workspaceRef(c)
	read := func(ctx context.Context) error {
		if e := s.workspaceGuard(ctx, c, g); e != nil {
			return e
		}
		return j.CheckAllocationRead(ctx, r, p)
	}
	create := func(ctx context.Context) error {
		if e := s.workspaceGuard(ctx, c, g); e != nil {
			return e
		}
		return j.CheckAllocationCreate(ctx, r, p)
	}
	if w.BoundAt != nil {
		b, e := boundRecord(w, p)
		if e != nil {
			return zero, e
		}
		if e = read(ctx); e != nil {
			return zero, e
		}
		if e = api.RecheckBound(ctx, p, b); e != nil {
			return zero, e
		}
		return b, read(ctx)
	}
	var receipt kube.ClaimReceipt
	if w.ClaimCreateRequestedAt == nil {
		if e = j.RequestClaimCreate(ctx, r); e != nil {
			return zero, e
		}
		receipt, e = api.CreateClaimGuarded(ctx, p, create)
	} else {
		if e = read(ctx); e != nil {
			return zero, e
		}
		receipt, e = api.RecoverClaim(ctx, p)
	}
	if e != nil {
		return zero, e
	}
	if e = read(ctx); e != nil {
		return zero, e
	}
	if e = j.ObserveClaim(ctx, r, receipt); e != nil {
		return zero, e
	}
	if e = read(ctx); e != nil {
		return zero, e
	}
	b, e := api.ObserveBound(ctx, p, receipt)
	if e != nil {
		return zero, e
	}
	if e = read(ctx); e != nil {
		return zero, e
	}
	if e = j.ObserveBound(ctx, r, b); e != nil {
		return zero, e
	}
	return b, nil
}
