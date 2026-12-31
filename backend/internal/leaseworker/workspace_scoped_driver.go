package leaseworker

import (
	"context"
	"encoding/hex"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/broker"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
)

// The private capability controller has a bounded 45s management step;
// allow at least another 15s for journal/transport/worker bookkeeping.
// Shorter leases would repeatedly lose a token response under API latency.
const minimumScopedWorkspaceLease = time.Minute
const scopedWorkspaceTokenMargin = 10 * time.Second

type scopedWorkspaceAPI interface {
	Phase(kube.WorkspaceCapabilityPlan) (kube.PodAPI, kube.PhaseSecretAPI, error)
	Reclaimer(kube.WorkspaceCapabilityPlan) (kube.WorkspaceReclaimAPI, error)
	Close()
}
type scopedWorkspaceAcquisition struct {
	plan   kube.WorkspaceCapabilityPlan
	client scopedWorkspaceAPI
	retire string
	expiry time.Time
}
type workspaceCapabilitySource interface {
	Active(context.Context, workspace.Ref) ([]workspace.ActiveCapability, error)
	Acquire(context.Context, workspace.Ref, kube.WorkspacePlan, kube.BoundWorkspace, string, string) (scopedWorkspaceAcquisition, error)
	Retire(context.Context, workspace.Ref, string, string) (bool, error)
}
type brokerWorkspaceCapabilities struct {
	client *broker.WorkspaceCapabilityControllerClient
}

func (b brokerWorkspaceCapabilities) Active(ctx context.Context, r workspace.Ref) ([]workspace.ActiveCapability, error) {
	return b.client.Active(ctx, r)
}
func (b brokerWorkspaceCapabilities) Acquire(ctx context.Context, r workspace.Ref, p kube.WorkspacePlan, bound kube.BoundWorkspace, actor, mode string) (out scopedWorkspaceAcquisition, e error) {
	a, e := b.client.Acquire(ctx, r, p, bound, actor, mode)
	if e != nil {
		return out, e
	}
	out.plan, out.retire, out.expiry = a.Plan, a.RetireDigest, a.ExpiresAt
	if a.Client != nil {
		out.client = a.Client
	}
	return out, nil
}
func (b brokerWorkspaceCapabilities) Retire(ctx context.Context, r workspace.Ref, actor, digest string) (bool, error) {
	return b.client.Retire(ctx, r, actor, digest)
}

type cachedWorkspaceCapability struct {
	ref    workspace.Ref
	plan   kube.WorkspaceCapabilityPlan
	digest string
	client scopedWorkspaceAPI
	expiry time.Time
}

// scopedWorkspaceDriver is a per-execution private coordinator. It cannot
// fall back to preconfigured Pod/Secret/reclaim clients. Storage allocation
// and its reader remain separately pinned. Only the private controller can
// mint or revoke management grants; the worker never changes their journal.
type scopedWorkspaceDriver struct {
	base   workspaceDriver
	source workspaceCapabilitySource
	cached *cachedWorkspaceCapability
}

func newScopedWorkspaceDriver(base workspaceDriver, client *broker.WorkspaceCapabilityControllerClient) (*scopedWorkspaceDriver, error) {
	if client == nil {
		return nil, workspace.ErrUncertain
	}
	return newScopedWorkspaceDriverWithSource(base, brokerWorkspaceCapabilities{client})
}
func newScopedWorkspaceDriverWithSource(base workspaceDriver, source workspaceCapabilitySource) (*scopedWorkspaceDriver, error) {
	if source == nil || base.store == nil || base.store.ttl < minimumScopedWorkspaceLease || base.stage.Pods != nil || base.stage.Secrets != nil || base.collector.Pods != nil || base.collector.Secrets != nil || base.agent.Pods != nil || base.agent.Secrets != nil ||
		base.reclaimer.Claims != nil || base.reclaimer.Pods != nil || base.reclaimer.Reader.Namespaces != nil || base.reclaimer.Reader.Claims != nil || base.reclaimer.Reader.Volumes != nil || base.reclaimer.Reader.Classes != nil || base.reclaimer.Reader.Drivers != nil || base.result == nil {
		return nil, workspace.ErrUncertain
	}
	return &scopedWorkspaceDriver{base: base, source: source}, nil
}

// Close drops local credential material, NOT remote capability evidence.
// A lost worker must retain its durable reservation for exact recovery.
func (d *scopedWorkspaceDriver) Close() {
	if d != nil && d.cached != nil {
		d.cached.client.Close()
		d.cached = nil
	}
}

func desiredWorkspaceCapability(w model.ExecutionWorkspace, next workspaceStep) (actor, mode string, err error) {
	switch next.action {
	case workspaceProvision, workspaceAbort:
		return "", "", nil
	case workspaceStart, workspaceStop:
		switch next.phase {
		case workspace.Stage, workspace.Collector:
			actor = kube.WorkspaceTransferActor
		case workspace.Agent:
			actor = kube.WorkspaceAgentActor
		default:
			return "", "", workspace.ErrUncertain
		}
		if next.action == workspaceStart {
			mode = kube.WorkspaceLaunchCapability
		} else {
			mode = kube.WorkspaceCleanupCapability
		}
		return actor, mode, nil
	case workspaceComplete:
		// First observe the owner-scoped artifact candidate, then reclaim
		// storage, then revoke the last grant before result finalization.
		if w.AbortedAt == nil && w.ArtifactID == nil && w.SuspendVerifiedAt == nil {
			return "", "", nil
		}
		if w.ClaimCreateRequestedAt != nil && w.ReclaimedAt == nil {
			if w.BoundAt == nil {
				return "", "", workspace.ErrUncertain
			}
			return kube.WorkspaceReclaimActor, kube.WorkspaceCleanupCapability, nil
		}
		return "", "", nil
	default:
		return "", "", workspace.ErrUncertain
	}
}
func workspaceCapabilityDigest(v string) bool {
	b, e := hex.DecodeString(v)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == v
}

func matchesActiveCapability(g workspace.ActiveCapability, c *cachedWorkspaceCapability, r workspace.Ref) bool {
	return c != nil && c.ref == r && g.Digest == c.digest && g.Actor == c.plan.Actor && g.Mode == c.plan.Mode && g.HolderID == r.HolderID && g.Fence == r.Fence && g.Generation == c.plan.Generation
}

// reconcileGrant returns ready only with an exact current journal pointer
// and a usable locally held transient client (or no required capability).
// The second result is a scheduling hint only: positively observed object
// creation/recovery, a received token, or confirmed complete retirement.
// Acquires and retirements each consume a step, never a provider mutation
// in the same step. A lost token is explicitly retired before rotation.
func (d *scopedWorkspaceDriver) reconcileGrant(ctx context.Context, r workspace.Ref, p kube.WorkspacePlan, b kube.BoundWorkspace, actor, mode string) (bool, bool, error) {
	active, e := d.source.Active(ctx, r)
	if e != nil {
		return false, false, e
	}
	if active == nil || len(active) > 3 {
		return false, false, workspace.ErrUncertain
	}
	seen := map[string]bool{}
	var wanted *workspace.ActiveCapability
	for i := range active {
		g := &active[i]
		validActor := g.Actor == kube.WorkspaceTransferActor || g.Actor == kube.WorkspaceAgentActor || g.Actor == kube.WorkspaceReclaimActor
		validMode := g.Mode == kube.WorkspaceCleanupCapability || g.Mode == kube.WorkspaceLaunchCapability && g.Actor != kube.WorkspaceReclaimActor
		if !validActor || !validMode || !workspaceCapabilityDigest(g.Digest) || seen[g.Actor] || g.HolderID == uuid.Nil || g.Fence < 1 || g.Fence > r.Fence || g.Fence == r.Fence && g.HolderID != r.HolderID || g.Generation < 1 || g.Generation > 1024 {
			return false, false, workspace.ErrUncertain
		}
		seen[g.Actor] = true
		if g.Actor == actor && g.Mode == mode && g.HolderID == r.HolderID && g.Fence == r.Fence {
			wanted = g
		}
	}
	// Never retain a client that is no longer the exact desired active
	// grant, even while another actor's retirement is in progress.
	if d.cached != nil && (wanted == nil || !matchesActiveCapability(*wanted, d.cached, r) || !d.cached.expiry.After(time.Now().Add(scopedWorkspaceTokenMargin)) || d.cached.plan.Workspace != p || d.cached.plan.Bound != b) {
		d.Close()
	}
	// Remove inactive or prior-fence grants first, even if a different
	// phase could start. Use exact digest, never an actor-wide deletion.
	for _, g := range active {
		if wanted != nil && g.Digest == wanted.Digest {
			continue
		}
		retired, e := d.source.Retire(ctx, r, g.Actor, g.Digest)
		return false, retired && e == nil, e
	}
	if actor == "" {
		d.Close()
		return true, false, nil
	}
	if wanted != nil && matchesActiveCapability(*wanted, d.cached, r) && d.cached.expiry.After(time.Now().Add(scopedWorkspaceTokenMargin)) && d.cached.plan.Workspace == p && d.cached.plan.Bound == b {
		return true, false, nil
	}
	d.Close()
	acquired, e := d.source.Acquire(ctx, r, p, b, actor, mode)
	if e != nil {
		return false, false, e
	}
	if acquired.retire != "" {
		if acquired.client != nil {
			acquired.client.Close()
			return false, false, workspace.ErrUncertain
		}
		if wanted == nil || acquired.retire != wanted.Digest {
			return false, false, workspace.ErrUncertain
		}
		retired, e := d.source.Retire(ctx, r, actor, acquired.retire)
		return false, retired && e == nil, e
	}
	plan := acquired.plan
	digest, e := plan.Digest()
	if e != nil || plan.Workspace != p || plan.Bound != b || plan.HolderID != r.HolderID || plan.Fence != r.Fence || plan.Actor != actor || plan.Mode != mode || wanted != nil && wanted.Digest != digest {
		if acquired.client != nil {
			acquired.client.Close()
		}
		return false, false, workspace.ErrUncertain
	}
	// A successful plan-only AcquireStep has durably observed one exact
	// capability object. The next step still re-reads current journal,
	// access and installation; advanced is only a bounded scheduling hint.
	if acquired.client == nil {
		if !acquired.expiry.IsZero() {
			return false, false, workspace.ErrUncertain
		}
		return false, true, nil
	}
	if !acquired.expiry.After(time.Now().Add(scopedWorkspaceTokenMargin)) {
		acquired.client.Close()
		return false, false, workspace.ErrUncertain
	}
	d.cached = &cachedWorkspaceCapability{ref: r, plan: plan, digest: digest, client: acquired.client, expiry: acquired.expiry}
	return false, true, nil
}

func (d *scopedWorkspaceDriver) step(ctx context.Context, c *Claim, g *Guard) (bool, bool, error) {
	if d == nil || d.base.store == nil || d.source == nil {
		return false, false, workspace.ErrUncertain
	}
	s := d.base.store
	if done, e := s.workspaceFinished(ctx, c, g); done || e != nil {
		d.Close()
		return done, false, e
	}
	if _, e := s.heartbeatWorkspace(ctx, c, g); e != nil {
		d.Close()
		return false, false, e
	}
	ctx, cancel := context.WithTimeout(ctx, s.ttl-5*time.Second)
	defer cancel()
	w, rows, p, e := s.workspaceRecord(ctx, c, g)
	if e != nil {
		d.Close()
		return false, false, e
	}
	ref := workspaceRef(c)
	if d.cached != nil && d.cached.ref != ref {
		d.Close()
	}
	next, e := chooseWorkspaceStep(w, rows, ref)
	if e != nil {
		return false, false, e
	}
	if aborted, e := d.base.checkLaunchStep(ctx, c, g, w, next); aborted || e != nil {
		d.Close()
		return false, false, e
	}
	if next.action == workspaceProvision || next.action == workspaceAbort {
		d.Close()
		done, e := d.base.perform(ctx, c, g, next)
		return done, false, e
	}
	actor, mode, e := desiredWorkspaceCapability(w, next)
	if e != nil {
		return false, false, e
	}
	if w.BoundAt == nil {
		// No capability can exist before a bound workspace. Only a
		// cancelled never-created allocation may reach completion.
		if actor != "" || next.action != workspaceComplete || w.ClaimCreateRequestedAt != nil {
			return false, false, workspace.ErrUncertain
		}
		d.Close()
		done, e := s.completeWorkspace(ctx, c, g, d.base.result, kube.WorkspaceReclaimAPI{})
		return done, false, e
	}
	b, e := boundRecord(w, p)
	if e != nil {
		return false, false, e
	}
	ready, advanced, e := d.reconcileGrant(ctx, ref, p, b, actor, mode)
	if e != nil || !ready {
		return false, advanced && e == nil, e
	}
	if e = s.workspaceGuard(ctx, c, g); e != nil {
		d.Close()
		return false, false, e
	}
	if next.action == workspaceComplete {
		if w.AbortedAt == nil && w.ArtifactID == nil && w.SuspendVerifiedAt == nil {
			return false, false, s.observeWorkspaceCandidate(ctx, c, g, d.base.result, w, rows)
		}
		if actor == kube.WorkspaceReclaimActor {
			reclaimer, e := d.cached.client.Reclaimer(d.cached.plan)
			if e != nil {
				return false, false, e
			}
			_, e = s.reclaimWorkspace(ctx, c, g, reclaimer)
			return false, false, e
		}
		// All active grants are gone. The result controller independently
		// verifies exact revocation, provider stop and reclaim receipts.
		done, e := s.completeWorkspace(ctx, c, g, d.base.result, kube.WorkspaceReclaimAPI{})
		return done, false, e
	}
	if d.cached == nil {
		return false, false, workspace.ErrUncertain
	}
	pods, secrets, e := d.cached.client.Phase(d.cached.plan)
	if e != nil {
		return false, false, e
	}
	base := d.base // inject only the currently scoped actor clients
	switch next.phase {
	case workspace.Stage:
		base.stage.Pods, base.stage.Secrets, base.stage.Storage = pods, secrets, base.storage
	case workspace.Agent:
		base.agent.Pods, base.agent.Secrets, base.agent.Storage = pods, secrets, base.storage
	case workspace.Collector:
		base.collector.Pods, base.collector.Secrets, base.collector.Storage = pods, secrets, base.storage
	default:
		return false, false, workspace.ErrUncertain
	}
	done, e := base.perform(ctx, c, g, next)
	return done, false, e
}
