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
		if l.row == nil || l.row.AgentRunMode != env.WorkspaceInteractiveV1 {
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
