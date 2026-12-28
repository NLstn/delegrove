package leaseworker

import (
	"context"
	"errors"

	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
)

// workspaceDriver is an internal one-step coordinator, not a production
// dispatcher. All provider clients must be independently attested and scoped
// to this exact execution by the trusted installation. No capability factory,
// raw user credentials, arbitrary input or public assignment is provided here.
type workspaceDriver struct {
	store      *Store
	storage    kube.WorkspaceAPI
	stage      phaseProviderConfig
	agent      agentProviderConfig
	collector  phaseProviderConfig
	issuer     phaseCredentialIssuer
	transferCA []byte
	reclaimer  kube.WorkspaceReclaimAPI
	result     workspaceResultController
}

type workspaceAction int

const (
	workspaceProvision workspaceAction = iota + 1
	workspaceStart
	workspaceStop
	workspaceAbort
	workspaceComplete
)

type workspaceStep struct {
	action workspaceAction
	phase  string
}

// chooseWorkspaceStep consumes only validated journal state. The provider
// and journal methods independently reauthorize every possible side effect.
// In particular an expired holder cannot launch, a lost response never
// repeats an external create, and a planned-but-never-created phase has
// nothing to stop.
func chooseWorkspaceStep(w model.ExecutionWorkspace, rows []model.WorkspacePhase, ref workspace.Ref) (workspaceStep, error) {
	if w.ExecutionID != ref.ExecutionID || w.SessionID != ref.SessionID || w.Binding != ref.Binding {
		return workspaceStep{}, workspace.ErrUncertain
	}
	phases := map[string]model.WorkspacePhase{}
	for _, p := range rows {
		if p.ExecutionID != w.ExecutionID || (p.Phase != workspace.Stage && p.Phase != workspace.Agent && p.Phase != workspace.Collector) {
			return workspaceStep{}, workspace.ErrUncertain
		}
		if _, ok := phases[p.Phase]; ok {
			return workspaceStep{}, workspace.ErrUncertain
		}
		phases[p.Phase] = p
	}
	order := []string{workspace.Stage, workspace.Agent, workspace.Collector}
	if w.AbortedAt != nil {
		// With a prior create intent, read-only recovery of the original
		// allocation is necessary even after cancellation. A missing or
		// pending claim cannot be treated as reclaimed. No new create.
		if w.ClaimCreateRequestedAt != nil && w.BoundAt == nil {
			return workspaceStep{action: workspaceProvision}, nil
		}
		for _, phase := range order {
			p := phases[phase]
			if p.CreateRequestedAt != nil && p.AbsentAt == nil {
				return workspaceStep{workspaceStop, phase}, nil
			}
		}
		return workspaceStep{action: workspaceComplete}, nil
	}
	original := w.LaunchHolderID == ref.HolderID && w.LaunchFence == ref.Fence
	if w.BoundAt == nil {
		if !original {
			return workspaceStep{}, workspace.ErrUncertain
		}
		return workspaceStep{action: workspaceProvision}, nil
	}
	for _, phase := range order {
		p := phases[phase]
		if p.AbsentAt != nil {
			if p.TerminalObservedAt == nil || !p.TerminalSuccess {
				return workspaceStep{}, workspace.ErrUncertain
			}
			continue
		}
		if !original {
			// A successor may only clean up aborted attempts or finalize
			// an already-completed result. It cannot advance a phase.
			return workspaceStep{}, workspace.ErrUncertain
		}
		if p.SecretObservedAt != nil || p.ProviderStopJSON != "" || p.TerminalObservedAt != nil || p.NeverActivatedAt != nil {
			return workspaceStep{workspaceStop, phase}, nil
		}
		if p.SecretCreateRequestedAt == nil && (p.AgentCredentialRequestedAt != nil || p.CredentialIssuedAt != nil || p.ActivationRequestedAt != nil) {
			// The signer/key or activation boundary was interrupted before
			// an exact Secret intent. Do not generate another credential
			// or reopen the gate. Abort and recover positive stop evidence.
			return workspaceStep{action: workspaceAbort}, nil
		}
		// The start methods themselves perform only read recovery once an
		// exact create or Secret intent exists.
		return workspaceStep{workspaceStart, phase}, nil
	}
	return workspaceStep{action: workspaceComplete}, nil
}

// step advances at most one authenticated, guarded lifecycle operation.
// Callers retain the advisory guard and schedule the next heartbeat step;
// they must not treat a false result, an error, or context cancellation as
// releasing capacity. A durable terminal transaction is the sole success.
func (d workspaceDriver) step(ctx context.Context, c *Claim, g *Guard) (bool, error) {
	s := d.store
	if s == nil {
		return false, workspace.ErrUncertain
	}
	if done, e := s.workspaceFinished(ctx, c, g); e != nil || done {
		return done, e
	}
	if _, e := s.heartbeatWorkspace(ctx, c, g); e != nil {
		return false, e
	}
	w, rows, _, e := s.workspaceRecord(ctx, c, g)
	if e != nil {
		return false, e
	}
	ref := workspaceRef(c)
	next, e := chooseWorkspaceStep(w, rows, ref)
	if e != nil {
		return false, e
	}
	if aborted, e := d.checkLaunchStep(ctx, c, g, w, next); aborted || e != nil {
		return false, e
	}
	return d.perform(ctx, c, g, next)
}

func (d workspaceDriver) checkLaunchStep(ctx context.Context, c *Claim, g *Guard, w model.ExecutionWorkspace, next workspaceStep) (bool, error) {
	s := d.store
	ref := workspaceRef(c)
	var e error
	// A drifted installation during an active phase must be transitioned
	// to aborted cleanup, not treated as a successful ongoing session.
	// Cleanup is still permitted by the positive-stop journal guards.
	if w.AbortedAt == nil && (next.action == workspaceStart || next.action == workspaceStop) {
		var guard kube.PhaseGuard
		switch next.phase {
		case workspace.Stage:
			guard = d.stage.LaunchGuard
		case workspace.Agent:
			guard = d.agent.LaunchGuard
		case workspace.Collector:
			guard = d.collector.LaunchGuard
		}
		if e = s.checkWorkspaceLaunch(ctx, c, g, guard); e != nil {
			if stale := s.workspaceGuard(ctx, c, g); stale != nil {
				return true, stale
			}
			return true, workspace.New(s.db).Abort(ctx, ref, model.Failed)
		}
	}
	return false, nil
}

// perform is called only after the current guarded lifecycle step has been
// selected and checked. The scoped coordinator supplies exact transient
// phase clients; the older private fixture supplies its attested clients.
func (d workspaceDriver) perform(ctx context.Context, c *Claim, g *Guard, next workspaceStep) (bool, error) {
	s := d.store
	ref := workspaceRef(c)
	var e error
	switch next.action {
	case workspaceProvision:
		_, e = s.provisionWorkspace(ctx, c, g, d.storage)
		if errors.Is(e, kube.ErrWorkspacePending) {
			e = nil
		}
	case workspaceAbort:
		if e = s.workspaceGuard(ctx, c, g); e == nil {
			e = workspace.New(s.db).Abort(ctx, ref, model.Failed)
		}
	case workspaceStart:
		switch next.phase {
		case workspace.Stage:
			_, e = s.startWorkspaceTransfer(ctx, c, g, next.phase, d.stage, d.issuer, d.transferCA)
		case workspace.Agent:
			_, e = s.startWorkspaceAgent(ctx, c, g, d.agent)
		case workspace.Collector:
			_, e = s.startWorkspaceTransfer(ctx, c, g, next.phase, d.collector, d.issuer, d.transferCA)
		default:
			e = workspace.ErrUncertain
		}
	case workspaceStop:
		switch next.phase {
		case workspace.Stage:
			_, e = s.finishWorkspaceTransfer(ctx, c, g, next.phase, d.stage)
		case workspace.Agent:
			_, e = s.finishWorkspaceAgent(ctx, c, g, d.agent)
		case workspace.Collector:
			_, e = s.finishWorkspaceTransfer(ctx, c, g, next.phase, d.collector)
		default:
			e = workspace.ErrUncertain
		}
	case workspaceComplete:
		return s.completeWorkspace(ctx, c, g, d.result, d.reclaimer)
	default:
		e = workspace.ErrUncertain
	}
	return false, e
}
