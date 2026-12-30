package workspace

import (
	"context"
	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
)

// InteractiveCollectorPin independently verifies the current opaque
// collector TLS credential and original stopped interactive generation.
// Its return value is nonsecret historical evidence for trusted control
// redaction only, not a way to reauthorize the stopped agent.
func (j *Journal) InteractiveCollectorPin(ctx context.Context, c PhaseCredential) (runtimegrant.RuntimeGrantPin, error) {
	var out runtimegrant.RuntimeGrantPin
	e := j.transaction(ctx, c.ref, true, func(l *locked) error {
		if l.row == nil || l.row.AgentRunMode != env.WorkspaceInteractiveV1 || l.lease.Result != model.Succeeded {
			return ErrStale
		}
		if _, _, e := l.authenticatedPhase(c, CollectorProof); e != nil {
			return e
		}
		all, e := l.phases()
		if e != nil {
			return e
		}
		p := all[Agent]
		if !completed(p) || p.SecretObservedAt == nil || p.SecretRemovedAt == nil || p.CredentialIssuedAt == nil || p.CredentialExpiresAt == nil || p.TerminalFinishedAt == nil || !l.interactiveFinishProven(*p.TerminalFinishedAt) {
			return ErrUncertain
		}
		pod, e := uuid.Parse(p.PodUID)
		if e != nil || pod == uuid.Nil || pod.String() != p.PodUID {
			return ErrUncertain
		}
		expected := runtimegrant.RuntimeBinding{Scope: runtimegrant.Scope{SessionID: l.session.ID, ExecutionID: l.execution.ID, OwnerID: l.scope.Owner, TeamID: l.scope.Team, Fence: l.row.LaunchFence}, HolderID: l.row.LaunchHolderID, PodID: pod, Installation: l.row.Binding, InputDigest: l.row.AgentInputDigest, PhasePlanDigest: p.PlanDigest, CertificateDigest: p.CredentialDigest, AccessEpoch: l.row.AccessRevision, Mode: l.row.AgentRunMode}
		var grant model.InteractiveRuntimeGrant
		if e = l.tx.Take(&grant, "execution_id = ?", l.execution.ID).Error; e != nil {
			return ErrStale
		}
		pin := runtimeGrantPin(grant)
		var proof model.InteractiveFinishProof
		if e = l.tx.Take(&proof, "execution_id = ?", l.execution.ID).Error; e != nil || proof.GrantGeneration != pin.Generation || !pin.Valid() || expected != pin.Binding || p.CredentialExpiresAt.UnixMilli() != pin.ExpiresMillis || !grant.ModelPin().Valid() {
			return ErrStale
		}
		out = pin
		return nil
	})
	if e != nil {
		return runtimegrant.RuntimeGrantPin{}, e
	}
	return out, nil
}

// InteractiveSuspendedCollectorPin returns the historical generation only
// to the current authenticated stopped collector; unlike ordinary Finish,
// it requires the exact suspend stop authorization and positive provider
// termination/absence. It cannot grant the old agent any new activity.
func (j *Journal) InteractiveSuspendedCollectorPin(ctx context.Context, c PhaseCredential) (runtimegrant.RuntimeGrantPin, model.InteractiveModelPin, error) {
	var pin runtimegrant.RuntimeGrantPin
	var modelPin model.InteractiveModelPin
	e := j.transaction(ctx, c.ref, true, func(l *locked) error {
		if l.row == nil || l.row.AgentRunMode != env.WorkspaceInteractiveV1 || l.lease.Result != model.Suspended {
			return ErrStale
		}
		if _, _, e := l.authenticatedPhase(c, CollectorProof); e != nil {
			return e
		}
		all, e := l.phases()
		if e != nil {
			return e
		}
		pin, modelPin, e = l.suspendedPin(all)
		return e
	})
	if e != nil {
		return runtimegrant.RuntimeGrantPin{}, model.InteractiveModelPin{}, e
	}
	return pin, modelPin, nil
}

func (l *locked) suspendedPin(all map[string]*model.WorkspacePhase) (runtimegrant.RuntimeGrantPin, model.InteractiveModelPin, error) {
	p := all[Agent]
	if !completed(p) || p.SecretObservedAt == nil || p.SecretRemovedAt == nil || p.CredentialIssuedAt == nil || p.CredentialExpiresAt == nil || p.TerminalFinishedAt == nil ||
		!l.suspendStopProven(*p.TerminalFinishedAt) || VerifyCompletedProviderPhase(l.identity(p), *p, l.now) != nil {
		return runtimegrant.RuntimeGrantPin{}, model.InteractiveModelPin{}, ErrUncertain
	}
	pod, e := uuid.Parse(p.PodUID)
	if e != nil || pod == uuid.Nil || pod.String() != p.PodUID {
		return runtimegrant.RuntimeGrantPin{}, model.InteractiveModelPin{}, ErrUncertain
	}
	expected := runtimegrant.RuntimeBinding{Scope: runtimegrant.Scope{SessionID: l.session.ID, ExecutionID: l.execution.ID, OwnerID: l.scope.Owner, TeamID: l.scope.Team, Fence: l.row.LaunchFence}, HolderID: l.row.LaunchHolderID, PodID: pod, Installation: l.row.Binding, InputDigest: l.row.AgentInputDigest, PhasePlanDigest: p.PlanDigest, CertificateDigest: p.CredentialDigest, AccessEpoch: l.row.AccessRevision, Mode: l.row.AgentRunMode}
	var grant model.InteractiveRuntimeGrant
	if e = l.tx.Take(&grant, "execution_id = ?", l.execution.ID).Error; e != nil {
		return runtimegrant.RuntimeGrantPin{}, model.InteractiveModelPin{}, ErrStale
	}
	current := runtimeGrantPin(grant)
	var proof model.InteractiveSuspendStopProof
	if e = l.tx.Take(&proof, "execution_id = ?", l.execution.ID).Error; e != nil || proof.GrantGeneration != current.Generation || !current.Valid() || expected != current.Binding || p.CredentialExpiresAt.UnixMilli() != current.ExpiresMillis || !grant.ModelPin().Valid() {
		return runtimegrant.RuntimeGrantPin{}, model.InteractiveModelPin{}, ErrStale
	}
	return current, grant.ModelPin(), nil
}

// SuspendedSettlementPin is controller-side historical provenance for
// pre-reclaim reopening or final settlement. No live agent credential
// or source permission is conferred by this method.
func (j *Journal) SuspendedSettlementPin(ctx context.Context, r Ref, afterReclaim bool) (runtimegrant.RuntimeGrantPin, model.InteractiveModelPin, error) {
	var pin runtimegrant.RuntimeGrantPin
	var modelPin model.InteractiveModelPin
	e := j.transaction(ctx, r, true, func(l *locked) error {
		if l.row == nil || l.row.AgentRunMode != env.WorkspaceInteractiveV1 || l.lease.Phase != Cleaning || l.lease.Result != model.Suspended || !l.original() ||
			l.session.Status != model.Running || l.row.AbortedAt != nil || !l.now.Before(l.lease.Deadline) || l.scope.CheckMembership(l.tx, false) != nil || l.revision != l.row.AccessRevision {
			return ErrStale
		}
		frozen, e := model.CheckSessionEnvironment(l.tx, l.session.ID, l.scope)
		if e != nil || frozen.ManifestDigest != l.row.EnvironmentDigest || frozen.ResolutionDigest != l.row.ResolutionDigest {
			return ErrStale
		}
		all, e := l.phases()
		if e != nil {
			return e
		}
		if !l.completedSuspended(all, true) {
			return ErrUncertain
		}
		if afterReclaim {
			if e = l.finalizationEvidence(all); e != nil {
				return e
			}
		} else {
			if l.authorize() != nil || l.row.ReclaimRequestedAt != nil || l.capabilitiesRevoked() != nil {
				return ErrUncertain
			}
		}
		pin, modelPin, e = l.suspendedPin(all)
		return e
	})
	if e != nil {
		return runtimegrant.RuntimeGrantPin{}, model.InteractiveModelPin{}, e
	}
	return pin, modelPin, nil
}
