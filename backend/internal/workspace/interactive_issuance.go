package workspace

import (
	"context"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
)

// The private mode-specific issuer calls this after verifying the exact
// controller and positively activated dedicated plan. The legacy one-shot
// methods continue to reject the mode. No request chooses a certificate
// identity, fingerprint or expiry.
// The restored branch is deliberately not selected by the run mode:
// it reconstructs the exact prompt-free previously pinned successor
// input, and is only called by separate trusted restored operations.
func (l *locked) interactiveIssuancePhaseFor(r Ref, id PhaseIdentity, restored *env.WorkspaceResumeBinding) (*model.WorkspacePhase, AgentInputPin, error) {
	var zero AgentInputPin
	if id.Phase != Agent || l.row == nil || l.row.AgentRunMode != env.WorkspaceInteractiveV1 || (restored == nil && !l.initialExecution()) {
		return nil, zero, ErrStale
	}
	pin, e := PinnedAgentInput(*l.row)
	if e != nil || pin.JiraEnabled || pin.RunMode != env.WorkspaceInteractiveV1 {
		return nil, zero, ErrStale
	}
	if restored != nil {
		input, e := l.resumeInputPin(r, *restored)
		defer clear(input.Data)
		if e != nil || input.Pin != pin {
			return nil, zero, ErrStale
		}
	}
	p, all, e := l.phaseFor(id, false)
	if e != nil || p.RunSeconds > 600 {
		return nil, zero, ErrUncertain
	}
	active, e := l.activeAgent(all, id.PodUID)
	if e != nil || active != p || p.SecretCreateRequestedAt != nil || p.CredentialIssuedAt != nil {
		return nil, zero, ErrUncertain
	}
	return p, pin, nil
}
func (j *Journal) RequestInteractiveCredential(ctx context.Context, r Ref, id PhaseIdentity) error {
	return j.requestInteractiveCredential(ctx, r, id, nil)
}

// RequestRestoredInteractiveCredential commits a separate worker-owned
// intent for the exact canonical resume input. It never signs or issues
// a grant; private control must authenticate the keyed source afterward.
func (j *Journal) RequestRestoredInteractiveCredential(ctx context.Context, r Ref, id PhaseIdentity, restored env.WorkspaceResumeBinding) error {
	if !restored.Valid() {
		return ErrStale
	}
	return j.requestInteractiveCredential(ctx, r, id, &restored)
}
func (j *Journal) requestInteractiveCredential(ctx context.Context, r Ref, id PhaseIdentity, restored *env.WorkspaceResumeBinding) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		p, _, e := l.interactiveIssuancePhaseFor(r, id, restored)
		if e != nil {
			return e
		}
		if p.AgentCredentialRequestedAt != nil {
			return ErrUncertain
		}
		// Once committed, a lost request response is cleanup-only.
		return l.phaseUpdate(p, map[string]any{"agent_credential_requested_at": l.now})
	})
}

// A restored issuance must preserve the predecessor's exact frozen
// model connection/generation/policy, not merely its alias. The caller's
// keyed predecessor check still authenticates this historical grant.
func (l *locked) restoredModelMatches(restored env.WorkspaceResumeBinding, pin model.InteractiveModelPin) bool {
	var prior model.InteractiveRuntimeGrant
	return restored.Valid() && pin.Valid() &&
		l.tx.Take(&prior, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ?", restored.PredecessorExecutionID, restored.SessionID, l.scope.Owner, l.scope.Team, restored.PredecessorFence).Error == nil &&
		prior.Mode == env.WorkspaceInteractiveV1 && prior.Installation == l.lease.Binding && prior.AccessEpoch == l.revision && prior.ModelPin() == pin
}

// InteractiveCertificateSigner is strictly local trusted cryptography. No
// external request or network operation may happen while the policy,
// session and lease locks are held. The caller must not deliver the
// resulting DER unless IssueInteractiveCredential commits.
type InteractiveCertificateSigner func(runtimegrant.RuntimeBinding, time.Time, time.Time) (string, error)
type InteractiveModelAuthorizer func(*gorm.DB, model.Scope, string) (model.InteractiveModelPin, error)

// IssueInteractiveCredential atomically pins the positive leaf digest and
// one immutable grant generation before returning any local/bridge
// capability. A second issuance is refused even if the response was lost.
// Controller and signing CA lifetimes bound the supplied trusted limit.
func (j *Journal) IssueInteractiveCredential(ctx context.Context, r Ref, id PhaseIdentity, keys *runtimegrant.RuntimeCapabilityKeyring, limit time.Time, authorizeModel InteractiveModelAuthorizer, sign InteractiveCertificateSigner) (runtimegrant.RuntimeGrantPin, runtimegrant.RuntimeGrantSecrets, error) {
	return j.issueInteractiveCredential(ctx, r, id, keys, limit, nil, authorizeModel, sign)
}

// IssueRestoredInteractiveCredential additionally requires the locked
// trusted predecessor/source callback at the actual issuance transaction.
// The caller must independently verify current upstream access before
// entering and after committing, and bind the model to the retained pin.
func (j *Journal) IssueRestoredInteractiveCredential(ctx context.Context, r Ref, id PhaseIdentity, keys *runtimegrant.RuntimeCapabilityKeyring, limit time.Time, authorizeResume ResumeAgentInputAuthorizer, authorizeModel InteractiveModelAuthorizer, sign InteractiveCertificateSigner) (runtimegrant.RuntimeGrantPin, runtimegrant.RuntimeGrantSecrets, error) {
	if authorizeResume == nil {
		return runtimegrant.RuntimeGrantPin{}, runtimegrant.RuntimeGrantSecrets{}, ErrStale
	}
	return j.issueInteractiveCredential(ctx, r, id, keys, limit, authorizeResume, authorizeModel, sign)
}
func (j *Journal) issueInteractiveCredential(ctx context.Context, r Ref, id PhaseIdentity, keys *runtimegrant.RuntimeCapabilityKeyring, limit time.Time, authorizeResume ResumeAgentInputAuthorizer, authorizeModel InteractiveModelAuthorizer, sign InteractiveCertificateSigner) (runtimegrant.RuntimeGrantPin, runtimegrant.RuntimeGrantSecrets, error) {
	var out runtimegrant.RuntimeGrantPin
	var secrets runtimegrant.RuntimeGrantSecrets
	if keys == nil || authorizeModel == nil || sign == nil || limit.IsZero() {
		return out, secrets, ErrStale
	}
	e := j.transaction(ctx, r, true, func(l *locked) error {
		var restored *env.WorkspaceResumeBinding
		if authorizeResume != nil {
			bound, e := authorizeResume(l.tx)
			if e != nil || !bound.Valid() {
				return ErrStale
			}
			restored = &bound
		}
		p, pin, e := l.interactiveIssuancePhaseFor(r, id, restored)
		if e != nil || p.AgentCredentialRequestedAt == nil {
			return ErrStale
		}
		var prior int64
		if l.tx.Model(&model.InteractiveRuntimeGrant{}).Where("execution_id = ?", r.ExecutionID).Count(&prior).Error != nil || prior != 0 {
			return ErrUncertain
		}
		modelPin, e := authorizeModel(l.tx, l.scope, pin.ModelAlias)
		if e != nil || !modelPin.Valid() || modelPin.Alias != pin.ModelAlias || (restored != nil && !l.restoredModelMatches(*restored, modelPin)) {
			return ErrStale
		}
		pod, e := uuid.Parse(id.PodUID)
		if e != nil || pod == uuid.Nil || pod.String() != id.PodUID {
			return ErrStale
		}
		expiry := l.now.Add(runtimegrant.MaxLife)
		for _, cap := range []time.Time{l.lease.Deadline, limit} {
			if cap.Before(expiry) {
				expiry = cap
			}
		}
		expiry = expiry.UTC().Truncate(time.Second)
		if !l.now.Before(expiry) {
			return ErrStale
		}
		b := runtimegrant.RuntimeBinding{Scope: runtimegrant.Scope{SessionID: l.session.ID, ExecutionID: l.execution.ID, OwnerID: l.scope.Owner, TeamID: l.scope.Team, Fence: r.Fence}, HolderID: r.HolderID, PodID: pod, Installation: r.Binding, InputDigest: pin.Digest, PhasePlanDigest: p.PlanDigest, AccessEpoch: l.revision, Mode: pin.RunMode}
		fp, e := sign(b, l.now, expiry)
		if e != nil || !hashValid(fp, 32) {
			return ErrUncertain
		}
		b.CertificateDigest = fp
		if !b.Valid() {
			return ErrStale
		}
		grant, e := keys.NewPin(b, l.now, expiry)
		if e != nil {
			return ErrUncertain
		}
		material, e := keys.SecretsForPin(grant, b, l.now)
		if e != nil {
			return ErrUncertain
		}
		if e = l.phaseUpdate(p, map[string]any{"credential_issued_at": l.now, "credential_digest": fp, "credential_expires_at": expiry}); e != nil {
			return e
		}
		row := runtimeGrantModel(grant)
		row.BindModel(modelPin)
		if l.tx.Create(&row).Error != nil {
			return ErrUncertain
		}
		out, secrets = grant, material
		return nil
	})
	if e != nil {
		return runtimegrant.RuntimeGrantPin{}, runtimegrant.RuntimeGrantSecrets{}, ErrStale
	}
	return out, secrets, nil
}

// VerifyIssuedInteractiveGrant applies the same live policy, exact
// original phase and immutable grant after issuance and before controller
// delivery. It is not a new secret issuance or recovery API.
func (j *Journal) VerifyIssuedInteractiveGrant(ctx context.Context, r Ref, pin runtimegrant.RuntimeGrantPin, authorizeModel InteractiveModelAuthorizer) error {
	return j.verifyIssuedInteractiveGrant(ctx, r, pin, nil, authorizeModel)
}

// Recheck the exact restored input and issued generation before its
// first controller delivery. The post-issuance source callback must
// independently qualify the exact issued-but-not-projected grant.
func (j *Journal) VerifyIssuedRestoredInteractiveGrant(ctx context.Context, r Ref, pin runtimegrant.RuntimeGrantPin, authorizeResume ResumeAgentInputAuthorizer, authorizeModel InteractiveModelAuthorizer) error {
	if authorizeResume == nil {
		return ErrStale
	}
	return j.verifyIssuedInteractiveGrant(ctx, r, pin, authorizeResume, authorizeModel)
}
func (j *Journal) verifyIssuedInteractiveGrant(ctx context.Context, r Ref, pin runtimegrant.RuntimeGrantPin, authorizeResume ResumeAgentInputAuthorizer, authorizeModel InteractiveModelAuthorizer) error {
	if authorizeModel == nil {
		return ErrStale
	}
	return j.transaction(ctx, r, true, func(l *locked) error {
		var b runtimegrant.RuntimeBinding
		var expires time.Time
		var restored *env.WorkspaceResumeBinding
		var e error
		if authorizeResume == nil {
			b, expires, e = l.interactiveRuntimeBinding(r, func(*gorm.DB) (runtimegrant.RuntimeBinding, time.Time, error) {
				return pin.Binding, time.UnixMilli(pin.ExpiresMillis).UTC(), nil
			}, true)
		} else {
			bound, err := authorizeResume(l.tx)
			if err != nil || !bound.Valid() {
				return ErrStale
			}
			restored = &bound
			input, err := l.resumeInputPin(r, bound)
			defer clear(input.Data)
			if err != nil {
				return ErrStale
			}
			durable, err := PinnedAgentInput(*l.row)
			if err != nil || durable != input.Pin {
				return ErrStale
			}
			var certExpiry time.Time
			b, certExpiry, expires, e = l.currentScopedRuntimeBinding(r, true)
			if e != nil || !certExpiry.Equal(time.UnixMilli(pin.ExpiresMillis).UTC()) {
				return ErrStale
			}
		}
		if e != nil || b != pin.Binding || !pin.Live(l.now) || pin.ExpiresMillis > expires.UnixMilli() {
			return ErrStale
		}
		var row model.InteractiveRuntimeGrant
		if l.tx.Take(&row, "execution_id = ?", r.ExecutionID).Error != nil || runtimeGrantPin(row) != pin || !row.ModelPin().Valid() {
			return ErrStale
		}
		current, e := authorizeModel(l.tx, l.scope, row.ModelAlias)
		if e != nil || current != row.ModelPin() || (restored != nil && !l.restoredModelMatches(*restored, current)) {
			return ErrStale
		}
		return nil
	})
}
