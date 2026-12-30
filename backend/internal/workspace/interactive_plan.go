package workspace

import (
	"context"
	"time"

	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	node "k8s.io/api/node/v1"
)

// InteractivePhasePlan returns only trusted nonsecret exact identity and
// reserved resources, derived from the durable approved session and
// observed allocation. The policy/runtime class are supplied by the
// separately authorized private installer/provider, never by the task.
type InteractivePhasePlan struct {
	Phase   PhasePlan
	Attempt kube.Attempt
}

func (l *locked) interactivePlan(r Ref, policy kube.WorkspaceInteractivePolicy, rc *node.RuntimeClass, seconds int64, restored bool) (InteractivePhasePlan, error) {
	var out InteractivePhasePlan
	if l.row == nil || l.initialExecution() == restored || l.row.AgentRunMode != env.WorkspaceInteractiveV1 || policy.RunMode != env.WorkspaceInteractiveV1 || policy.Installation != r.Binding || policy.JiraEnabled || seconds < 1 || seconds > 600 || time.Duration(seconds)*time.Second > l.lease.Deadline.Sub(l.now)+time.Second {
		return out, ErrUncertain
	}
	pin, e := PinnedAgentInput(*l.row)
	if e != nil || pin.RunMode != env.WorkspaceInteractiveV1 || pin.JiraEnabled || pin.Digest != policy.InputDigest || pin.Image != policy.AgentImage || pin.ModelAlias != policy.ModelAlias || l.row.EnvironmentDigest != policy.ManifestDigest || l.plan.Namespace != policy.Sandbox.Namespace {
		return out, ErrStale
	}
	all, e := l.phases()
	if e != nil {
		return out, e
	}
	if e = l.readyFor(Agent, all); e != nil {
		return out, e
	}
	bound, e := l.bound()
	if e != nil {
		return out, e
	}
	if l.lease.ReservedCPUMilli != l.session.CPUMilli || l.lease.ReservedMemoryMiB != l.session.MemoryMiB {
		return out, ErrUncertain
	}
	a := kube.Attempt{ExecutionID: r.ExecutionID, Fence: l.row.LaunchFence, CPUMilli: l.session.CPUMilli, MemoryMiB: l.session.MemoryMiB, ScratchMiB: l.session.ScratchMiB, Processes: l.session.Processes, Seconds: seconds}
	var name, d string
	if restored {
		provenance, e := l.restoredPlanBinding()
		if e != nil {
			return out, e
		}
		prepared, e := l.resumeInputPin(r, provenance)
		defer clear(prepared.Data)
		if e != nil || prepared.Pin != pin {
			return out, ErrStale
		}
		restoredPolicy, e := kube.NewWorkspaceRestoredInteractivePolicy(policy, prepared.Data)
		if e != nil {
			return out, ErrStale
		}
		name, d, e = kube.WorkspaceRestoredInteractivePlanIdentity(restoredPolicy, a, l.plan, bound, rc)
		if e != nil {
			return out, e
		}
	} else {
		name, d, e = kube.WorkspaceInteractivePlanIdentity(policy, a, l.plan, bound, rc)
	}
	if e != nil || name != phaseName(r.ExecutionID, l.row.LaunchFence, Agent) || !hashValid(d, 32) {
		return out, ErrUncertain
	}
	return InteractivePhasePlan{Phase: PhasePlan{Phase: Agent, Name: name, Digest: d, RunSeconds: seconds}, Attempt: a}, nil
}

// PlanInteractiveAgentPhase is deliberately separate from PlanPhase.
// It derives the exact dedicated Pod digest instead of admitting a
// generic caller-supplied digest for the reserved run mode.
func (j *Journal) PlanInteractiveAgentPhase(ctx context.Context, r Ref, policy kube.WorkspaceInteractivePolicy, rc *node.RuntimeClass, seconds int64) (InteractivePhasePlan, error) {
	return j.planInteractiveAgentPhase(ctx, r, policy, rc, seconds, false)
}

// PlanRestoredInteractiveAgentPhase requires the immutable controller pin
// and reconstructs the exact prompt-free input at the plan boundary.
func (j *Journal) PlanRestoredInteractiveAgentPhase(ctx context.Context, r Ref, policy kube.WorkspaceInteractivePolicy, rc *node.RuntimeClass, seconds int64) (InteractivePhasePlan, error) {
	return j.planInteractiveAgentPhase(ctx, r, policy, rc, seconds, true)
}
func (j *Journal) planInteractiveAgentPhase(ctx context.Context, r Ref, policy kube.WorkspaceInteractivePolicy, rc *node.RuntimeClass, seconds int64, restored bool) (InteractivePhasePlan, error) {
	var out InteractivePhasePlan
	e := j.transaction(ctx, r, true, func(l *locked) error {
		plan, e := l.interactivePlan(r, policy, rc, seconds, restored)
		if e != nil {
			return e
		}
		all, e := l.phases()
		if e != nil {
			return e
		}
		if old := all[Agent]; old != nil {
			if !samePhasePlan(old, plan.Phase) {
				return ErrUncertain
			}
			out = plan
			return nil
		}
		p := plan.Phase
		if e = l.tx.Create(&model.WorkspacePhase{ExecutionID: r.ExecutionID, Phase: Agent, LaunchFence: l.row.LaunchFence, NamespaceUID: l.row.NamespaceUID, PodName: p.Name, PlanDigest: p.Digest, RunSeconds: p.RunSeconds}).Error; e != nil {
			return e
		}
		if e = l.planAgentReceipt(p); e != nil {
			return e
		}
		out = plan
		return nil
	})
	if e != nil {
		return InteractivePhasePlan{}, e
	}
	return out, nil
}

// RequestInteractiveAgentCreate repeats the exact provider plan
// derivation under current locked authorization. The old one-shot create
// intent path still rejects interactive mode.
func (j *Journal) RequestInteractiveAgentCreate(ctx context.Context, r Ref, policy kube.WorkspaceInteractivePolicy, rc *node.RuntimeClass, seconds int64) (InteractivePhasePlan, error) {
	return j.requestInteractiveAgentCreate(ctx, r, policy, rc, seconds, false)
}

// RequestRestoredInteractiveAgentCreate independently reconstructs the
// exact restored plan from current local access, frozen input and persisted
// provenance before committing the once-only create intent. Upstream source
// reauthorization for restored credential issuance remains separate.
func (j *Journal) RequestRestoredInteractiveAgentCreate(ctx context.Context, r Ref, policy kube.WorkspaceInteractivePolicy, rc *node.RuntimeClass, seconds int64) (InteractivePhasePlan, error) {
	return j.requestInteractiveAgentCreate(ctx, r, policy, rc, seconds, true)
}
func (j *Journal) requestInteractiveAgentCreate(ctx context.Context, r Ref, policy kube.WorkspaceInteractivePolicy, rc *node.RuntimeClass, seconds int64, restored bool) (InteractivePhasePlan, error) {
	var out InteractivePhasePlan
	e := j.transaction(ctx, r, true, func(l *locked) error {
		plan, e := l.interactivePlan(r, policy, rc, seconds, restored)
		if e != nil {
			return e
		}
		all, e := l.phases()
		if e != nil {
			return e
		}
		p := all[Agent]
		if !samePhasePlan(p, plan.Phase) || p.CreateRequestedAt != nil || p.PodUID != "" {
			return ErrUncertain
		}
		if e = l.phaseUpdate(p, map[string]any{"create_requested_at": l.now}); e != nil {
			return e
		}
		out = plan
		return nil
	})
	if e != nil {
		return InteractivePhasePlan{}, e
	}
	return out, nil
}
